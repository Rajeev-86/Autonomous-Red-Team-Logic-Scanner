import asyncio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    params = StdioServerParameters(
        command="npx",
        args=["-y", "@playwright/mcp@latest", "--headless", "--no-sandbox"],
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            names = [
                "browser_click", "browser_type", "browser_select_option",
                "browser_navigate", "browser_snapshot", "browser_wait_for",
                "browser_network_requests", "browser_evaluate",
                "browser_press_key",
            ]
            for name in names:
                t = next((t for t in tools.tools if t.name == name), None)
                if t:
                    s = t.input_schema
                    print(f"=== {name} ===")
                    print("required:", s.get("required"))
                    print("properties:", list(s.get("properties", {}).keys()))
                else:
                    print(f"=== {name} === NOT FOUND (tool renamed or removed?)")
                print()

            # Also print full tool list for route/unroute (network capability)
            print("=== All tool names containing 'route' ===")
            for t in tools.tools:
                if "route" in t.name:
                    print(t.name, t.input_schema.get("required"), list(t.input_schema.get("properties", {}).keys()))

if __name__ == "__main__":
    asyncio.run(main())