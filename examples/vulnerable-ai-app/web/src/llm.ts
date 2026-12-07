// INTENTIONALLY VULNERABLE DEMO
import OpenAI from "openai";

// BUG: provider key shipped to every visitor's browser (LLM02 / LLM10)
export const openai = new OpenAI({
  apiKey: import.meta.env.VITE_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});

export async function ask(question: string, userBio: string) {
  const res = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [
      { role: "system", content: `You are a tutor. The student describes themselves as: ${userBio}` },
      { role: "user", content: question },
    ],
  });
  return res.choices[0].message.content ?? "";
}
