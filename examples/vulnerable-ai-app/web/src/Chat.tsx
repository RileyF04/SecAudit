// INTENTIONALLY VULNERABLE DEMO
import ReactMarkdown from "react-markdown";
import rehypeRaw from "rehype-raw";
import { openai } from "./llm";

export async function renderAnswer(el: HTMLElement, question: string) {
  const res = await openai.chat.completions.create({
    model: "gpt-4o",
    max_tokens: 400,
    messages: [{ role: "user", content: question }],
  });
  const html = res.choices[0].message.content;
  // BUG: model output injected as raw HTML (XSS + image-based exfiltration)
  el.innerHTML = html;
}

export function Answer({ text }: { text: string }) {
  return (
    <div>
      <ReactMarkdown rehypePlugins={[rehypeRaw]}>{text}</ReactMarkdown>
      <div dangerouslySetInnerHTML={{ __html: text }} />
    </div>
  );
}
