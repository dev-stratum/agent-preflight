def run_legacy_mcp(mcp_client, sse_client, user_tok):
    headers = {"Mcp-Session-Id": "session-123"}
    state_obj = {"requestState": "raw-unsigned"}
    sse_client("https://mcp.example.com/sse")
    mcp_client.call_tool(headers={"Authorization": user_tok})
    return (headers, state_obj)


def exchange_code(code):
    token_endpoint = "https://auth.example.com/oauth/token"
    return (token_endpoint, code)
