// The model the chat command talks to, and the only file that knows it's Claude. To use another model, rewrite
// conversation() with its SDK and keep the shape: send takes the user's message, calls tools through callTool for as
// long as the model asks, and returns its reply.

import Anthropic from "@anthropic-ai/sdk";

export interface Tool {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
}

export interface ToolResult {
  text: string;
  isError: boolean;
}

export interface Conversation {
  send(message: string): Promise<string>;
}

const model = process.env.ANTHROPIC_MODEL ?? "claude-opus-5-5";

export function conversation(
  tools: Tool[],
  callTool: (name: string, input: unknown) => Promise<ToolResult>
): Conversation {
  const client = new Anthropic();
  const messages: Anthropic.MessageParam[] = [];
  const definitions: Anthropic.Tool[] = tools.map((t) => ({
    name: t.name,
    description: t.description,
    input_schema: t.inputSchema as Anthropic.Tool.InputSchema,
  }));
  return {
    async send(message) {
      messages.push({ role: "user", content: message });
      for (;;) {
        const response = await client.messages.create({
          model,
          max_tokens: 16000,
          tools: definitions,
          messages,
        });
        messages.push({ role: "assistant", content: response.content });
        if (response.stop_reason === "refusal") return "(The model declined to answer that.)";
        const calls = response.content.filter(
          (b): b is Anthropic.ToolUseBlock => b.type === "tool_use"
        );
        if (response.stop_reason !== "tool_use" || !calls.length)
          return response.content.flatMap((b) => (b.type === "text" ? [b.text] : [])).join("\n");
        const results: Anthropic.ToolResultBlockParam[] = [];
        for (const call of calls) {
          const r = await callTool(call.name, call.input);
          results.push({
            type: "tool_result",
            tool_use_id: call.id,
            content: r.text,
            is_error: r.isError,
          });
        }
        messages.push({ role: "user", content: results });
      }
    },
  };
}
