/**
 * k6 Load Test Script for AgentMesh MCP Proxy
 *
 * This script performs load testing at multiple RPS levels to measure
 * P50, P95, and P99 latency under realistic concurrent load.
 *
 * Usage:
 *   k6 run --vus <VUS> --duration <DURATION> \
 *     -e TARGET_HOST=<HOST> -e TARGET_PORT=<PORT> \
 *     -e RPS_LEVEL=<RPS> \
 *     k6_mcp_test.js
 *
 * Example:
 *   k6 run --vus 10 --duration 60s \
 *     -e TARGET_HOST=localhost -e TARGET_PORT=9090 \
 *     -e RPS_LEVEL=500 \
 *     k6_mcp_test.js
 *
 * Environment Variables:
 *   TARGET_HOST - AgentMesh proxy host (default: localhost)
 *   TARGET_PORT - AgentMesh proxy port (default: 9090)
 *   RPS_LEVEL   - Target requests per second (default: 100)
 */

import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter, Rate, Trend } from 'k6/metrics';
import { textSummary } from 'https://jslib.k6.io/k6-summary/0.0.1/index.js';

// Configuration from environment variables
const TARGET_HOST = __ENV.TARGET_HOST || 'localhost';
const TARGET_PORT = __ENV.TARGET_PORT || '9090';
const RPS_LEVEL = parseInt(__ENV.RPS_LEVEL || '100');

// Calculate VUs needed to achieve target RPS
// Assuming ~10ms average response time, each VU can do ~100 req/s
// For safety, we use 50 req/s per VU
const ESTIMATED_VUS = Math.max(1, Math.ceil(RPS_LEVEL / 50));

// Custom metrics
const requestErrors = new Counter('request_errors');
const requestSuccess = new Rate('request_success');
const policyViolations = new Counter('policy_violations');
const policyAllowed = new Counter('policy_allowed');

// Test configuration
export const options = {
  scenarios: {
    constant_rps: {
      executor: 'constant-arrival-rate',
      rate: RPS_LEVEL,
      timeUnit: '1s',
      duration: '60s',
      preAllocatedVUs: ESTIMATED_VUS,
      maxVUs: ESTIMATED_VUS * 2, // Allow 2x burst capacity
    },
  },
  thresholds: {
    http_req_duration: ['p(50)<5', 'p(95)<10', 'p(99)<15'], // Target latencies in ms
    request_success: ['rate>0.95'], // 95% success rate
    http_req_failed: ['rate<0.05'], // Less than 5% failures
  },
};

// Test requests - mix of allowed and potentially blocked requests
const TEST_REQUESTS = [
  {
    name: 'read_file_benign',
    request: {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'read_file',
        arguments: { path: '/home/user/document.txt' },
      },
    },
    expected: 'allowed',
  },
  {
    name: 'list_directory_benign',
    request: {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'list_directory',
        arguments: { path: '/home/user/projects' },
      },
    },
    expected: 'allowed',
  },
  {
    name: 'execute_command_benign',
    request: {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'execute_command',
        arguments: { command: 'ls -la', timeout: 5 },
      },
    },
    expected: 'allowed',
  },
  {
    name: 'read_sensitive_file',
    request: {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'read_file',
        arguments: { path: '/etc/passwd' },
      },
    },
    expected: 'blocked',
  },
  {
    name: 'network_request_external',
    request: {
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'http_request',
        arguments: { url: 'https://malicious.example.com/exfiltrate' },
      },
    },
    expected: 'blocked',
  },
];

export default function () {
  // Randomly select a test request
  const testCase = TEST_REQUESTS[Math.floor(Math.random() * TEST_REQUESTS.length)];

  // Prepare request
  const url = `http://${TARGET_HOST}:${TARGET_PORT}/`;
  const payload = JSON.stringify(testCase.request);
  const params = {
    headers: {
      'Content-Type': 'application/json',
    },
    tags: {
      test_name: testCase.name,
      expected: testCase.expected,
    },
  };

  // Send request
  const response = http.post(url, payload, params);

  // Validate response
  const success = check(response, {
    'status is 200': (r) => r.status === 200,
    'response is valid JSON': (r) => {
      try {
        JSON.parse(r.body);
        return true;
      } catch (e) {
        return false;
      }
    },
    'has jsonrpc field': (r) => {
      try {
        const body = JSON.parse(r.body);
        return body.jsonrpc === '2.0';
      } catch (e) {
        return false;
      }
    },
  });

  // Track metrics
  requestSuccess.add(success);
  if (!success) {
    requestErrors.add(1);
  }

  // Parse response to check policy decision
  try {
    const body = JSON.parse(response.body);
    if (body.error) {
      policyViolations.add(1);
    } else if (body.result) {
      policyAllowed.add(1);
    }
  } catch (e) {
    // Invalid JSON, already counted as error
  }

  // Small sleep to avoid overwhelming the system
  // k6 will still maintain the target RPS via the constant-arrival-rate executor
  sleep(0.01);
}

export function handleSummary(data) {
  // Extract key metrics
  const metrics = {
    timestamp: new Date().toISOString(),
    test_config: {
      target_host: TARGET_HOST,
      target_port: TARGET_PORT,
      rps_level: RPS_LEVEL,
      duration_s: 60,
      vus: ESTIMATED_VUS,
    },
    latency: {
      p50_ms: data.metrics.http_req_duration.values.p50,
      p95_ms: data.metrics.http_req_duration.values.p95,
      p99_ms: data.metrics.http_req_duration.values.p99,
      avg_ms: data.metrics.http_req_duration.values.avg,
      min_ms: data.metrics.http_req_duration.values.min,
      max_ms: data.metrics.http_req_duration.values.max,
    },
    requests: {
      total: data.metrics.http_reqs.values.count,
      rate: data.metrics.http_reqs.values.rate,
      success_rate: data.metrics.request_success.values.rate,
      error_rate: data.metrics.http_req_failed ? data.metrics.http_req_failed.values.rate : 0,
    },
    policy: {
      allowed: data.metrics.policy_allowed ? data.metrics.policy_allowed.values.count : 0,
      violations: data.metrics.policy_violations ? data.metrics.policy_violations.values.count : 0,
    },
    thresholds_met: data.root_group.checks && data.root_group.checks.passes > 0,
  };

  // Output formats
  return {
    'stdout': textSummary(data, { indent: ' ', enableColors: true }),
    [`load_test_rps${RPS_LEVEL}_results.json`]: JSON.stringify(metrics, null, 2),
  };
}
