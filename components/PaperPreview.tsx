"use client";

import React, { useEffect, useState } from "react";
import Image from "next/image";
import { Download, FileText, Printer, RefreshCw, Shield } from "lucide-react";
import type { InlineToken, PaperBlock, PaperVariant, ParsedPaper } from "@/lib/guardmas/paper";

function renderTokens(tokens: InlineToken[]) {
  return tokens.map((tok, i) => {
    switch (tok.type) {
      case "bold":
        return (
          <strong key={i} className="font-semibold text-slate-900">
            {tok.value}
          </strong>
        );
      case "italic":
        return (
          <em key={i} className="italic">
            {tok.value}
          </em>
        );
      case "code":
        return (
          <code
            key={i}
            className="font-mono text-[0.86em] bg-slate-100 text-slate-800 px-1 py-0.5 rounded"
          >
            {tok.value}
          </code>
        );
      case "math":
        return (
          <span key={i} className="font-serif italic text-slate-900 px-0.5">
            {tok.value}
          </span>
        );
      case "cite":
        return (
          <a
            key={i}
            href="#paper-references"
            className="text-emerald-700 hover:underline font-medium"
          >
            {tok.label}
          </a>
        );
      case "ref":
        return (
          <span key={i} className="font-medium text-slate-900">
            {tok.label}
          </span>
        );
      case "url":
        return (
          <span key={i} className="font-mono text-[0.85em] text-slate-700 break-all">
            {tok.value}
          </span>
        );
      default:
        return <React.Fragment key={i}>{tok.value}</React.Fragment>;
    }
  });
}

function renderBlock(block: PaperBlock, idx: number) {
  switch (block.type) {
    case "section":
      return (
        <h2
          key={idx}
          id={block.id}
          className="text-base sm:text-lg font-serif font-bold uppercase tracking-wide text-slate-900 border-b border-slate-300 pb-1 mt-8 mb-3 scroll-mt-24"
        >
          {block.number}. {block.title}
        </h2>
      );
    case "subsection":
      return (
        <h3
          key={idx}
          id={block.id}
          className="text-sm sm:text-base font-serif font-bold italic text-slate-900 mt-5 mb-2 scroll-mt-24"
        >
          {block.label} {block.title}
        </h3>
      );
    case "paragraph_head":
      return (
        <p key={idx} className="font-serif text-[14.5px] leading-7 text-slate-800 mb-3 text-justify">
          <strong className="font-semibold text-slate-900">{block.title}. </strong>
          {renderTokens(block.body)}
        </p>
      );
    case "paragraph":
      return (
        <p key={idx} className="font-serif text-[14.5px] leading-7 text-slate-800 mb-3 text-justify">
          {renderTokens(block.tokens)}
        </p>
      );
    case "list":
      if (block.ordered) {
        return (
          <ol
            key={idx}
            className="list-decimal pl-6 space-y-1.5 font-serif text-[14.5px] leading-7 text-slate-800 mb-3"
          >
            {block.items.map((item, j) => (
              <li key={j} className="text-justify">
                {renderTokens(item)}
              </li>
            ))}
          </ol>
        );
      }
      return (
        <ul
          key={idx}
          className="list-disc pl-6 space-y-1.5 font-serif text-[14.5px] leading-7 text-slate-800 mb-3"
        >
          {block.items.map((item, j) => (
            <li key={j} className="text-justify">
              {renderTokens(item)}
            </li>
          ))}
        </ul>
      );
    case "equation":
      return (
        <div
          key={idx}
          className="my-4 px-4 py-2.5 bg-slate-50 border border-slate-200 rounded flex items-center justify-between gap-4 font-serif italic text-[14.5px] text-slate-900"
        >
          <span className="mx-auto text-center break-words">{block.latex}</span>
          <span className="not-italic text-xs font-mono text-slate-500 shrink-0">
            ({block.number})
          </span>
        </div>
      );
    case "env_box":
      return (
        <div
          key={idx}
          className="my-4 p-4 rounded-lg border-l-4 border-slate-800 bg-slate-50/90 font-serif text-[14px] leading-6 text-slate-800"
        >
          <div className="font-bold text-slate-900 mb-1">
            {block.kind}
            {block.number ? ` ${block.number}` : ""}
            {block.title ? ` (${block.title})` : ""}.
          </div>
          <div className="whitespace-pre-line">{renderTokens(block.body)}</div>
        </div>
      );
    case "figure":
      return (
        <figure
          key={idx}
          id={block.id}
          className="my-6 p-5 rounded-lg border border-slate-300 bg-slate-50/70 space-y-3"
        >
          {block.imageUrl ? (
            <div className="overflow-hidden rounded-md border border-slate-200 bg-white p-2 flex justify-center">
              <Image
                src={block.imageUrl}
                alt={`Figure ${block.number}`}
                width={680}
                height={320}
                referrerPolicy="no-referrer"
                className="w-full max-w-[680px] h-auto"
              />
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-2 text-center text-xs font-mono">
              {[
                { step: "Layer 1", title: "Taint + Slot Reg.", sub: "UNTRUSTED · R_slot" },
                { step: "Layer 2", title: "Attenuator", sub: "HMAC C'_j · quota β" },
                { step: "Layer 3", title: "PEP Gatekeeper", sub: "11.8 µs pre-exec check" },
                { step: "Layer 4", title: "Action Staging", sub: "78→18 · ≤35w · ΔC" },
              ].map((l) => (
                <div key={l.step} className="rounded border border-slate-300 bg-white p-3">
                  <div className="text-[10px] uppercase text-emerald-700 font-semibold">
                    {l.step}
                  </div>
                  <div className="font-sans font-semibold text-slate-900 mt-0.5">{l.title}</div>
                  <div className="text-[10px] text-slate-500 mt-0.5">{l.sub}</div>
                </div>
              ))}
            </div>
          )}
          <figcaption className="text-xs font-serif text-slate-600 text-center leading-relaxed">
            <strong className="text-slate-900">Fig. {block.number}.</strong> {block.caption}
          </figcaption>
        </figure>
      );
    case "table": {
      const t = block.table;
      const isWide = t.headers.length >= 7;
      return (
        <div
          key={idx}
          id={t.id}
          className="my-6 rounded-lg border border-slate-300 bg-white overflow-hidden"
        >
          <div className="px-4 py-2.5 bg-slate-50 border-b border-slate-200 text-xs font-serif text-slate-800">
            <strong className="uppercase tracking-wide text-slate-900">
              Table {t.number}.{" "}
            </strong>
            {renderTokens(t.caption)}
          </div>
          <div className="overflow-x-auto">
            <table className={`w-full ${isWide ? "text-[11px]" : "text-xs"} text-left border-collapse`}>
              <thead>
                <tr className="border-b-2 border-slate-800 bg-white">
                  {t.headers.map((h, hi) => (
                    <th
                      key={hi}
                      className={`${
                        isWide ? "px-2 py-1.5 leading-tight" : "px-3 py-2"
                      } font-sans font-semibold text-slate-900 align-bottom whitespace-normal`}
                    >
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {t.rows.map((r, ri) => {
                  if (r.isDivider) {
                    return (
                      <tr key={ri}>
                        <td colSpan={t.headers.length} className="border-t border-slate-300 p-0" />
                      </tr>
                    );
                  }
                  if (r.groupLabel) {
                    return (
                      <tr key={ri} className="bg-slate-50 border-y border-slate-200">
                        <td
                          colSpan={t.headers.length}
                          className={`${isWide ? "px-2 py-1.5" : "px-3 py-1.5"} font-serif italic text-slate-700`}
                        >
                          {r.groupLabel}
                        </td>
                      </tr>
                    );
                  }
                  return (
                    <tr
                      key={ri}
                      className={`border-b border-slate-100 ${
                        r.isBoldRow ? "bg-emerald-50/60 font-semibold text-slate-900" : "text-slate-700"
                      }`}
                    >
                      {r.cells.map((c, ci) => (
                        <td
                          key={ci}
                          className={`${
                            isWide ? "px-2 py-1.5 leading-snug" : "px-3 py-2"
                          } ${
                            ci === 0
                              ? "font-sans"
                              : isWide
                                ? "font-mono text-[10.5px]"
                                : "font-mono text-[11.5px]"
                          }`}
                        >
                          {c}
                        </td>
                      ))}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {t.footnotes.length > 0 && (
            <div className="px-4 py-2 bg-slate-50/70 border-t border-slate-200 space-y-1 text-[11px] font-serif text-slate-600 leading-relaxed">
              {t.footnotes.map((fn, fi) => (
                <p key={fi}>{renderTokens(fn)}</p>
              ))}
            </div>
          )}
        </div>
      );
    }
  }
}

export default function PaperPreview() {
  const [variant, setVariant] = useState<PaperVariant>("full");
  const [paper, setPaper] = useState<ParsedPaper | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const fetchPaper = async (targetVariant: PaperVariant) => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/paper?variant=${targetVariant}`, { cache: "no-store" });
      if (!res.ok) {
        const d = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(d.error || `HTTP ${res.status}`);
      }
      setPaper(await res.json());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load paper");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchPaper(variant);
  }, [variant]);

  if (loading && !paper) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-12 text-center text-sm text-slate-500">
        Rendering latest LaTeX manuscript from{" "}
        <code className="font-mono">/{variant === "tdsc" ? "paper_tdsc" : "paper"}/</code>...
      </div>
    );
  }

  if (error || !paper) {
    return (
      <div className="rounded-xl border border-rose-200 bg-rose-50 p-6 text-sm text-rose-800">
        Failed to render paper preview: {error || "Unknown error"}
      </div>
    );
  }

  const sections = paper.blocks.filter(
    (b): b is Extract<PaperBlock, { type: "section" }> => b.type === "section"
  );

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="rounded-xl border border-slate-200 bg-white p-4 space-y-3 print:hidden">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="w-9 h-9 rounded-lg bg-slate-900 text-white flex items-center justify-center shrink-0">
              <FileText className="w-4 h-4" />
            </div>
            <div>
              <div className="text-sm font-semibold text-slate-900">
                Live Manuscript Preview ({paper.sectionCount} sections, {paper.tableCount} tables,{" "}
                {paper.references.length} refs · {paper.estimatedPages})
              </div>
              <p className="text-xs text-slate-500">
                Rendered live from{" "}
                <code className="font-mono">
                  /{variant === "tdsc" ? "paper_tdsc" : "paper"}/
                </code>{" "}
                (no <code className="font-mono">pdflatex</code> binary in this sandbox; download
                the Overleaf <code className="font-mono">.zip</code> for exact IEEE PDF page count).
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => void fetchPaper(variant)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </button>
            <button
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              <Printer className="w-3.5 h-3.5" />
              Print / Save PDF
            </button>
            <a
              href={paper.overleafZipUrl}
              download={paper.overleafZipName}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium"
            >
              <Download className="w-3.5 h-3.5" />
              {variant === "tdsc" ? "Download TDSC .zip" : "Download Overleaf .zip"}
            </a>
          </div>
        </div>

        {/* Version switcher */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-2.5 border-t border-slate-100">
          <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setVariant("full")}
              className={`px-3 py-1 rounded-md font-medium transition cursor-pointer ${
                variant === "full"
                  ? "bg-white text-slate-900 shadow-sm"
                  : "text-slate-600 hover:text-slate-900"
              }`}
            >
              Full (18p · C&amp;S / arXiv)
            </button>
            <button
              type="button"
              onClick={() => setVariant("tdsc")}
              className={`px-3 py-1 rounded-md font-medium transition cursor-pointer ${
                variant === "tdsc"
                  ? "bg-white text-emerald-700 shadow-sm"
                  : "text-slate-600 hover:text-slate-900"
              }`}
            >
              IEEE TDSC (≤12p)
            </button>
          </div>
          <span className="text-[11px] font-mono text-slate-500">
            {variant === "tdsc"
              ? "IEEEtran [journal] · includes standalone supplementary.tex"
              : "Original 18-page manuscript · untouched for comparison"}
          </span>
        </div>
      </div>

      {/* Section jump bar */}
      <div className="flex flex-wrap gap-1.5 print:hidden">
        {sections.map((s) => (
          <a
            key={s.id}
            href={`#${s.id}`}
            className="px-2.5 py-1 rounded-md border border-slate-200 bg-white hover:bg-slate-50 text-xs text-slate-700"
          >
            {s.number}. {s.title}
          </a>
        ))}
        <a
          href="#paper-references"
          className="px-2.5 py-1 rounded-md border border-slate-200 bg-white hover:bg-slate-50 text-xs text-slate-700"
        >
          References
        </a>
      </div>

      {/* Paper sheet */}
      <article className="mx-auto max-w-[1120px] rounded-xl border border-slate-300 bg-white shadow-sm px-5 sm:px-9 py-10 print:shadow-none print:border-0 print:px-0">
        {/* IEEE Header */}
        <header className="text-center border-b border-slate-200 pb-6 mb-6 space-y-3">
          <div
            className={`inline-flex items-center gap-1.5 text-[11px] font-mono uppercase tracking-wider px-2.5 py-0.5 rounded border ${
              variant === "tdsc"
                ? "text-sky-800 bg-sky-50 border-sky-200"
                : "text-emerald-700 bg-emerald-50 border-emerald-200"
            }`}
          >
            <Shield className="w-3 h-3" />
            {paper.variantLabel}
          </div>
          <h1 className="font-serif text-xl sm:text-2xl font-bold leading-snug text-slate-900">
            {paper.title}
          </h1>
          <div className="font-serif text-sm text-slate-800 space-y-0.5">
            <div className="font-semibold">{paper.author}</div>
            <div className="text-xs italic text-slate-600">{paper.affiliation}</div>
            <div className="font-mono text-xs text-slate-500">{paper.email}</div>
          </div>
        </header>

        {/* Abstract */}
        <section className="mb-6 bg-slate-50/70 border border-slate-200 rounded-lg p-5">
          <div className="font-serif text-[14px] leading-7 text-slate-800 space-y-2.5 text-justify">
            {paper.abstract.map((p, i) => (
              <p key={i}>
                {i === 0 && (
                  <strong className="font-bold italic text-slate-900">Abstract—</strong>
                )}
                {renderTokens(p)}
              </p>
            ))}
          </div>
          <p className="mt-3 font-serif text-[13px] text-slate-700">
            <strong className="italic text-slate-900">Index Terms—</strong>
            {paper.keywords}
          </p>
        </section>

        {/* Body */}
        <div>{paper.blocks.map((block, idx) => renderBlock(block, idx))}</div>

        {/* References */}
        <section id="paper-references" className="mt-10 pt-4 border-t border-slate-300 scroll-mt-24">
          <h2 className="text-base font-serif font-bold uppercase tracking-wide text-slate-900 mb-3">
            References
          </h2>
          <ol className="space-y-2 font-serif text-[12.5px] leading-5 text-slate-700">
            {paper.references.map((ref) => (
              <li key={ref.key} className="flex gap-2">
                <span className="font-mono text-slate-500 shrink-0">[{ref.number}]</span>
                <span>
                  {ref.author}, “{ref.title},”{" "}
                  {ref.venue && <em className="italic">{ref.venue}, </em>}
                  {ref.year}.
                </span>
              </li>
            ))}
          </ol>
        </section>
      </article>
    </div>
  );
}
