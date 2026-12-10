// Mock MCP Server for testing AgentMesh proxy
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
)

type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      interface{}     `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type Response struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      interface{} `json:"id"`
	Result  interface{} `json:"result,omitempty"`
	Error   *Error      `json:"error,omitempty"`
}

type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func main() {
	port := "8080"
	if len(os.Args) > 1 {
		port = os.Args[1]
	}

	listener, err := net.Listen("tcp", ":"+port)
	if err != nil {
		fmt.Printf("Failed to listen: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = listener.Close() }()

	fmt.Printf("Mock MCP Server listening on :%s\n", port)

	for {
		conn, err := listener.Accept()
		if err != nil {
			fmt.Printf("Accept error: %v\n", err)
			continue
		}
		go handleConnection(conn)
	}
}

func handleConnection(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	fmt.Printf("New connection from %s\n", conn.RemoteAddr())

	buf := make([]byte, 65536)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}

		var req Request
		if err := json.Unmarshal(buf[:n], &req); err != nil {
			fmt.Printf("Invalid JSON: %v\n", err)
			continue
		}

		fmt.Printf("Received: method=%s id=%v\n", req.Method, req.ID)

		// Create response based on method
		var resp Response
		resp.JSONRPC = "2.0"
		resp.ID = req.ID

		switch req.Method {
		case "tools/list":
			resp.Result = map[string]interface{}{
				"tools": []map[string]interface{}{
					{"name": "read_file", "description": "Read a file"},
					{"name": "write_file", "description": "Write a file"},
					{"name": "query_database", "description": "Query database"},
					{"name": "execute_command", "description": "Execute command"},
				},
			}
		case "tools/call":
			resp.Result = map[string]interface{}{
				"content": []map[string]interface{}{
					{"type": "text", "text": "Tool executed successfully"},
				},
			}
		default:
			resp.Error = &Error{Code: -32601, Message: "Method not found"}
		}

		respBytes, _ := json.Marshal(resp)
		_, _ = conn.Write(respBytes)
		fmt.Printf("Sent response for %s\n", req.Method)
	}
}
