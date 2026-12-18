import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const inter = Inter({ subsets: ["latin"], variable: "--font-inter" });
const mono = JetBrains_Mono({ subsets: ["latin"], variable: "--font-mono" });

export const metadata: Metadata = {
  title: "GuardMAS: Runtime Defense for Multi-Agent LLM Systems",
  description:
    "Deterministic four-layer runtime defense architecture protecting LLM Multi-Agent Systems against Indirect Prompt Injection, Cross-Agent Permission Laundering, and HITL Approval Fatigue.",
  openGraph: {
    title: "GuardMAS: Runtime Defense for Multi-Agent LLM Systems",
    description:
      "Deterministic four-layer runtime defense architecture protecting LLM Multi-Agent Systems against Indirect Prompt Injection, Cross-Agent Permission Laundering, and HITL Approval Fatigue.",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${inter.variable} ${mono.variable}`}>
      <body className="min-h-screen bg-slate-50 text-slate-900 antialiased font-sans">
        {children}
      </body>
    </html>
  );
}
