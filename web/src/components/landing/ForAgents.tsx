import Link from "next/link";

import { CodeBlock } from "@/components/CodeBlock";
import { Section, TwoTone } from "@/components/Section";
import { ACTION_NAMES } from "@/lib/reference";

/** For AI agents: the focal element is the MCP config an agent needs to rent a phone. */
export function ForAgents({ gatewayUrl }: { gatewayUrl: string }) {
  return (
    <Section id="agents" label="For AI agents">
      <div className="grid grid-cols-1 items-center gap-12 md:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] md:gap-16">
        <div>
          <TwoTone ink="One call. A real phone." silver="For any agent that speaks MCP or HTTP." />
          <p className="lead mt-6">
            Add Spare once, and your agent can rent a phone, see its screen and use it like a person, then release
            it. Every minute is billed to your key.
          </p>
          <p className="mt-6 text-[15px] text-grey">
            {ACTION_NAMES.map((name, i) => (
              <span key={name}>
                <code className="font-mono text-[13.5px] text-ink">{name}</code>
                {i < ACTION_NAMES.length - 1 ? " · " : ""}
              </span>
            ))}
          </p>
          <Link href="/docs/mcp" className="link mt-8 inline-block text-[15px]">
            Read the MCP quickstart
          </Link>
        </div>
        <div>
          <CodeBlock label="Claude Code setup" className="!my-0">
            {`claude mcp add --transport http spare ${gatewayUrl}/mcp \\
  --header "Authorization: Bearer $SPARE_API_KEY"`}
          </CodeBlock>
          <CodeBlock label="MCP client config" className="!mb-0 !mt-4">
            {`{
  "mcpServers": {
    "spare": {
      "type": "http",
      "url": "${gatewayUrl}/mcp",
      "headers": { "Authorization": "Bearer spk_…" }
    }
  }
}`}
          </CodeBlock>
        </div>
      </div>
    </Section>
  );
}
