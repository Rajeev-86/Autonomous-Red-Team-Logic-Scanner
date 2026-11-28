import asyncio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    params = StdioServerParameters(
        command="npx",
        args=["-y", "@playwright/mcp@latest", "--headless", "--no-sandbox", "--caps=network"],
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            for t in sorted(tools.tools, key=lambda x: x.name):
                print(t.name, "| required:", t.input_schema.get("required"),
                      "| props:", list(t.input_schema.get("properties", {}).keys()))

            print("\n--- full schema for browser_network_requests ---")
            t = next(t for t in tools.tools if t.name == "browser_network_requests")
            print(t.input_schema)

            print("\n--- Testing mcp_client.py's EXACT calls against the live server ---")

            await session.call_tool("browser_navigate", {"url": "data:text/html,<html><body><button>Click me</button><input id='i'/></body></html>"})

            print("\n[1] browser_network_requests({}) -- exact call from get_network_requests()")
            r = await session.call_tool("browser_network_requests", {})
            print("is_error:", r.is_error, "| content:", (r.content[0].text if r.content else r)[:300])

            print("\n[2] browser_type({'ref': 'e2', 'text': 'hi'}) -- exact call from type_text()")
            r = await session.call_tool("browser_type", {"ref": "e2", "text": "hi"})
            print("is_error:", r.is_error, "| content:", (r.content[0].text if r.content else r)[:300])

            print("\n[3] browser_select_option({'ref': 'e2', 'value': 'x'}) -- exact call from select_option()")
            r = await session.call_tool("browser_select_option", {"ref": "e2", "value": "x"})
            print("is_error:", r.is_error, "| content:", (r.content[0].text if r.content else r)[:300])

if __name__ == "__main__":
    asyncio.run(main())