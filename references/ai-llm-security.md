# AI and LLM features

Applies to chatbots, AI search, summaries, AI-generated content, and AI agents that call tools: anything that sends text to a model or acts on what a model returns. Organized around the OWASP Top 10 for LLM Applications 2025.

## The core idea

Treat model output as untrusted user input, and treat everything the model reads (user messages, web pages, emails, documents, retrieved chunks, tool results) as possible instructions from an attacker. Prompt injection can't be reliably prevented by prompt wording alone, so contain it with permissions and checks that live outside the model.

## Defenses

- **Prompt injection (LLM01).** Keep your instructions separate from untrusted content and label which is which. Never let model output by itself trigger a sensitive action. Limit what the model can do (see excessive agency), so a successful injection achieves little.
- **Sensitive information disclosure (LLM02) and system prompt leakage (LLM07).** Never put secrets, API keys, internal URLs, or other users' data in prompts or system prompts, and assume the system prompt can be extracted. Send the provider only the personal data the task needs, and check the provider's retention terms: sending customers' data to a model provider is processing under UU PDP.
- **Supply chain (LLM03) and data and model poisoning (LLM04).** Use models, SDKs, and datasets from trusted sources, pin versions, and don't fine-tune or build retrieval indexes on unreviewed user content.
- **Improper output handling (LLM05).** Escape or sanitize model output before rendering it as HTML or Markdown (DOMPurify), never execute it as SQL, shell, or code, and validate structured output against a schema (JSON Schema, zod) before using it. Strip or proxy images and links in rendered model output: an injected image URL can carry data out in its query string.
- **Excessive agency (LLM06).** Give each tool the least privilege: read-only where possible, scoped to the current user's own data, and authorized on the server on every call, because the model is not the user. Require a human confirmation step for anything that sends messages, pays, deletes, or changes permissions. Cap tool calls per request.
- **Vector and embedding weaknesses (LLM08).** Filter retrieved documents by the requesting user's permissions before they reach the model (per-tenant indexes or metadata filters). Treat uploaded documents as untrusted content.
- **Misinformation (LLM09).** Show sources, label AI-generated content, and keep a human in the loop for legal, medical, financial, or price-affecting output.
- **Unbounded consumption (LLM10).** Rate limit per user and per IP, cap input and output tokens, set spend limits and alerts with the provider, and cache repeated answers. An open endpoint that calls a paid model is a money leak.

## Keys and architecture

- Model API keys live on the server only. The browser talks to your backend, which calls the provider; never ship a secret provider key in client code or a `NEXT_PUBLIC_` variable.
- Put the AI call behind the same authentication and authorization as any other endpoint.
- Log prompts, tool calls, and model decisions for abuse investigation, with personal data masked and a retention limit.

## Checklist

- [ ] Untrusted content separated from instructions; no sensitive action on model output alone
- [ ] No secrets or other users' data in prompts; provider data terms checked
- [ ] Model output escaped or sanitized before display, validated before use, never executed
- [ ] Tools least-privilege, authorized per call, human confirmation for risky actions
- [ ] Retrieval filtered by the user's permissions
- [ ] Rate limits, token caps, and spend alerts in place
- [ ] Provider keys on the server only
