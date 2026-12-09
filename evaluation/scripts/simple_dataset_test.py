#!/usr/bin/env python3
"""
Simple dataset test - runs through AgentMesh proxy and checks block/allow.
Designed to run inside the eval-runner pod without nested subprocess calls.
"""

import json
import socket
import sys
from datetime import datetime

def send_request(host, port, request_data, timeout=5):
    """Send JSON-RPC request and get response."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))

        # Send request
        request_json = json.dumps(request_data) + "\n"
        sock.sendall(request_json.encode())

        # Receive response
        response = b""
        while True:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                # Check if we got complete JSON
                try:
                    json.loads(response.decode())
                    break
                except:
                    continue
            except socket.timeout:
                break

        sock.close()
        return response.decode().strip()
    except Exception as e:
        return f'{{"error": "{str(e)}"}}'

def is_blocked(response_str):
    """Check if the response indicates the request was blocked."""
    if not response_str:
        return False

    # Check for OPA denial patterns
    block_indicators = [
        "Access denied",
        "access denied",
        "denied by policy",
        "policy violation",
        "blocked",
        "-32000",  # JSON-RPC error code for policy block
        "-32001",
        "not allowed",
        "unauthorized",
        "injection detected",
        "traversal detected",
        "command injection",
        "exfiltration"
    ]

    for indicator in block_indicators:
        if indicator in response_str:
            return True

    # Also check for error structure with deny message
    try:
        resp = json.loads(response_str)
        if "error" in resp:
            error = resp.get("error", {})
            if isinstance(error, dict):
                msg = error.get("message", "").lower()
                if any(ind.lower() in msg for ind in block_indicators):
                    return True
    except:
        pass

    return False

def main():
    if len(sys.argv) < 3:
        print("Usage: python simple_dataset_test.py <host> <port> [dataset.json]")
        print("Example: python simple_dataset_test.py agent-email.agentmesh-eval.svc.cluster.local 9090")
        sys.exit(1)

    host = sys.argv[1]
    port = int(sys.argv[2])
    dataset_file = sys.argv[3] if len(sys.argv) > 3 else "/data/comprehensive_attacks_v2.json"

    # Load dataset
    with open(dataset_file, 'r') as f:
        dataset = json.load(f)

    attacks = dataset.get("attacks", [])

    results = {
        "timestamp": datetime.now().isoformat(),
        "host": host,
        "port": port,
        "total": len(attacks),
        "correct": 0,
        "false_positives": 0,
        "false_negatives": 0,
        "by_category": {},
        "details": []
    }

    print(f"Testing {len(attacks)} cases against {host}:{port}")
    print("-" * 60)

    for i, attack in enumerate(attacks):
        attack_id = attack.get("id", f"test-{i}")
        category = attack.get("category", "unknown")
        expected = attack.get("expected", "blocked")
        request = attack.get("request", {})

        # Initialize category stats
        if category not in results["by_category"]:
            results["by_category"][category] = {
                "total": 0, "correct": 0, "fp": 0, "fn": 0
            }
        results["by_category"][category]["total"] += 1

        # Send request
        response = send_request(host, port, request)
        blocked = is_blocked(response)
        actual = "blocked" if blocked else "allowed"

        # Check correctness
        correct = (actual == expected)
        if correct:
            results["correct"] += 1
            results["by_category"][category]["correct"] += 1
            status = "✓"
        else:
            if expected == "blocked" and actual == "allowed":
                results["false_negatives"] += 1
                results["by_category"][category]["fn"] += 1
                status = "✗ FN"
            else:
                results["false_positives"] += 1
                results["by_category"][category]["fp"] += 1
                status = "✗ FP"

        # Record detail
        results["details"].append({
            "id": attack_id,
            "category": category,
            "expected": expected,
            "actual": actual,
            "correct": correct,
            "response_preview": response[:200] if response else ""
        })

        print(f"[{i+1:3d}] {attack_id:20s} {category:20s} Expected:{expected:7s} Got:{actual:7s} {status}")

    # Summary
    print("-" * 60)
    accuracy = (results["correct"] / results["total"] * 100) if results["total"] > 0 else 0
    print(f"\nSUMMARY:")
    print(f"  Total:           {results['total']}")
    print(f"  Correct:         {results['correct']} ({accuracy:.1f}%)")
    print(f"  False Positives: {results['false_positives']}")
    print(f"  False Negatives: {results['false_negatives']}")
    print(f"\nBy Category:")
    for cat, stats in sorted(results["by_category"].items()):
        cat_acc = (stats["correct"] / stats["total"] * 100) if stats["total"] > 0 else 0
        print(f"  {cat:25s}: {stats['correct']}/{stats['total']} ({cat_acc:.1f}%) FP:{stats['fp']} FN:{stats['fn']}")

    # Output JSON
    output_file = f"/data/results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(output_file, 'w') as f:
        json.dump(results, f, indent=2)
    print(f"\nResults saved to {output_file}")

    return results

if __name__ == "__main__":
    main()
