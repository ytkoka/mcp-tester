# Browsing tools, resources and prompts

← [Back to README](../README.md)

## Browse Tools


Switch to the **Tools** tab. Each tool card shows:
- Tool name and parameter count
- Estimated (or accurate) token cost badge, with a color-coded bar relative to the heaviest tool
- Expandable view with description, parameter tags (required ones are highlighted), and the full input schema
- **▶ Execute** section to call the tool and view the result inline

Use the **Search tools…** box to filter by name or description.

## Browse Resources

Switch to the **Resources** tab. Each resource card shows:
- Resource name and URI
- MIME type badge (if provided)
- Description
- **▶ Read** button — fetches the resource contents from the server and displays them inline
  - Text content is pretty-printed as JSON when parseable
  - Binary image blobs are rendered as `<img>` elements
  - Other binary content shows a type summary

Use the **Search resources…** box to filter by name, URI, or description.

## Browse Prompts

Switch to the **Prompts** tab. Each prompt card shows:
- Prompt name and argument count
- Description and argument tags (required ones are highlighted)
- Input form auto-generated from the argument list — one text field per argument
- **▶ Get Prompt** button — calls the server with the supplied arguments and renders the returned message list

Messages are displayed in a conversation view with **user** / **assistant** role labels.

Use the **Search prompts…** box to filter by name or description.

## Copy tool definitions

In the Server Info card's top-right corner (all tools at once) or on each individual tool card:
- **Claude Format** — uses `input_schema` key, ready for `anthropic.messages.create(tools=[…])`
- **MCP Format** — uses `inputSchema` key, the native MCP representation
