import fs from "node:fs";
import path from "node:path";

export type InlineToken =
  | { type: "text"; value: string }
  | { type: "bold"; value: string }
  | { type: "italic"; value: string }
  | { type: "code"; value: string }
  | { type: "math"; value: string }
  | { type: "cite"; keys: string[]; label: string }
  | { type: "ref"; label: string }
  | { type: "url"; value: string };

export interface ParsedTable {
  id: string;
  number: number;
  caption: InlineToken[];
  headers: string[];
  rows: Array<{
    isDivider?: boolean;
    groupLabel?: string;
    isBoldRow?: boolean;
    cells: string[];
  }>;
  footnotes: InlineToken[][];
}

export type PaperBlock =
  | { type: "section"; id: string; number: number; title: string }
  | { type: "subsection"; id: string; label: string; title: string }
  | { type: "paragraph_head"; title: string; body: InlineToken[] }
  | { type: "paragraph"; tokens: InlineToken[] }
  | { type: "list"; ordered: boolean; items: InlineToken[][] }
  | { type: "equation"; number: number; latex: string }
  | {
      type: "env_box";
      kind: "Definition" | "Theorem" | "Lemma" | "Proof" | "Algorithm";
      number?: number;
      title?: string;
      body: InlineToken[];
    }
  | { type: "table"; table: ParsedTable }
  | { type: "figure"; id?: string; number: number; caption: string; imageUrl?: string };

export interface BibEntry {
  key: string;
  number: number;
  author: string;
  title: string;
  venue: string;
  year: string;
}

export type PaperVariant = "full" | "tdsc";

export interface ParsedPaper {
  variant: PaperVariant;
  variantLabel: string;
  estimatedPages: string;
  title: string;
  author: string;
  affiliation: string;
  email: string;
  keywords: string;
  abstract: InlineToken[][];
  blocks: PaperBlock[];
  references: BibEntry[];
  tableCount: number;
  sectionCount: number;
  updatedAtIso: string;
  overleafZipUrl: string;
  overleafZipName: string;
}

function paperRoot(variant: PaperVariant = "full"): string {
  return path.join(process.cwd(), variant === "tdsc" ? "paper_tdsc" : "paper");
}

function stripLatexComments(src: string): string {
  return src
    .split(/\r?\n/)
    .map((line) => {
      let out = "";
      for (let i = 0; i < line.length; i++) {
        if (line[i] === "%" && (i === 0 || line[i - 1] !== "\\")) {
          break;
        }
        out += line[i];
      }
      return out;
    })
    .join("\n");
}

function parseBib(bibText: string): BibEntry[] {
  const entries: BibEntry[] = [];
  const regex = /@\w+\s*\{\s*([^,\s]+)\s*,([\s\S]*?)\n\}/g;
  let m: RegExpExecArray | null;
  let idx = 1;
  while ((m = regex.exec(bibText)) !== null) {
    const key = m[1].trim();
    const body = m[2];
    const getField = (name: string): string => {
      const fr = new RegExp(`\\b${name}\\s*=\\s*(\\{([\\s\\S]*?)\\}|"([^"]*)"|([\\w]+))`, "i");
      const fm = fr.exec(body);
      if (!fm) return "";
      return (fm[2] ?? fm[3] ?? fm[4] ?? "")
        .replace(/\\url\{([^}]+)\}/g, "$1")
        .replace(/[{}]/g, "")
        .replace(/\s+/g, " ")
        .trim();
    };
    const venue =
      getField("booktitle") || getField("journal") || getField("howpublished") || getField("publisher") || "";
    entries.push({
      key,
      number: idx++,
      author: getField("author"),
      title: getField("title"),
      venue,
      year: getField("year"),
    });
  }
  return entries;
}

function readBraced(s: string, start: number): [string, number] {
  if (s[start] !== "{") return ["", start];
  let depth = 0;
  let i = start;
  while (i < s.length) {
    if (s[i] === "\\" && (s[i + 1] === "{" || s[i + 1] === "}")) {
      i += 2;
      continue;
    }
    if (s[i] === "{") depth++;
    else if (s[i] === "}") {
      depth--;
      if (depth === 0) {
        return [s.slice(start + 1, i), i + 1];
      }
    }
    i++;
  }
  return [s.slice(start + 1), s.length];
}

function cleanLatexText(raw: string): string {
  return raw
    .replace(/\\&/g, "&")
    .replace(/\\%/g, "%")
    .replace(/\\_/g, "_")
    .replace(/\\#/g, "#")
    .replace(/\\\$/g, "$")
    .replace(/\\\{/g, "{")
    .replace(/\\\}/g, "}")
    .replace(/\\,/g, " ")
    .replace(/\\;/g, " ")
    .replace(/(?<!\\)\\ /g, " ")
    .replace(/\\allowbreak\s*/g, "")
    .replace(/\\!/g, "")
    .replace(/~/g, " ")
    .replace(/---/g, "—")
    .replace(/--/g, "–")
    .replace(/``/g, "“")
    .replace(/''/g, "”")
    .replace(/\\S~/g, "§")
    .replace(/\\S\s?/g, "§")
    .replace(/\\ast(?![a-zA-Z])/g, "*")
    .replace(/\\dagger(?![a-zA-Z])/g, "†")
    .replace(/\\ddagger(?![a-zA-Z])/g, "‡")
    .replace(/\^\s*([†‡*§])/g, "$1")
    .replace(/\\mu(?![a-zA-Z])/g, "μ")
    .replace(/\\beta(?![a-zA-Z])/g, "β")
    .replace(/\\sigma(?![a-zA-Z])/g, "σ")
    .replace(/\\epsilon(?![a-zA-Z])/g, "ε")
    .replace(/\\lambda(?![a-zA-Z])/g, "λ")
    .replace(/\\Delta(?![a-zA-Z])/g, "Δ")
    .replace(/\\(?:leq|le)(?![a-zA-Z])/g, "≤")
    .replace(/\\(?:geq|ge)(?![a-zA-Z])/g, "≥")
    .replace(/\\(?:neq|ne)(?![a-zA-Z])/g, "≠")
    .replace(/\\(?:rightarrow|to)(?![a-zA-Z])/g, "→")
    .replace(/\\downarrow(?![a-zA-Z])/g, "↓")
    .replace(/\\uparrow(?![a-zA-Z])/g, "↑")
    .replace(/\\times(?![a-zA-Z])/g, "×")
    .replace(/\\pm(?![a-zA-Z])/g, "±")
    .replace(/\\cdot(?![a-zA-Z])/g, "·")
    .replace(/\\otimes(?![a-zA-Z])/g, "⊗")
    .replace(/\\sqcup(?![a-zA-Z])/g, "⊔")
    .replace(/\\sqsubseteq(?![a-zA-Z])/g, "⊑")
    .replace(/\\in(?![a-zA-Z])/g, "∈")
    .replace(/\\notin(?![a-zA-Z])/g, "∉")
    .replace(/\\subseteq(?![a-zA-Z])/g, "⊆")
    .replace(/\\cup(?![a-zA-Z])/g, "∪")
    .replace(/\\cap(?![a-zA-Z])/g, "∩")
    .replace(/\\emptyset(?![a-zA-Z])/g, "∅")
    .replace(/\\forall(?![a-zA-Z])/g, "∀")
    .replace(/\\exists(?![a-zA-Z])/g, "∃")
    .replace(/\\Rightarrow(?![a-zA-Z])/g, "⇒")
    .replace(/\\langle(?![a-zA-Z])/g, "⟨")
    .replace(/\\rangle(?![a-zA-Z])/g, "⟩")
    .replace(/\\lceil(?![a-zA-Z])/g, "⌈")
    .replace(/\\rceil(?![a-zA-Z])/g, "⌉")
    .replace(/\\mathcal\{([^}]+)\}/g, "$1")
    .replace(/\\textsc\{([^}]+)\}/g, "$1")
    .replace(/\\text\{([^}]+)\}/g, "$1")
    .replace(/\\emph\{([^}]+)\}/g, "$1")
    .replace(/\\textbf\{([^}]+)\}/g, "$1")
    .replace(/\\textit\{([^}]+)\}/g, "$1")
    .replace(/\\texttt\{([^}]+)\}/g, "$1")
    .replace(/\\vec\{([^}]+)\}/g, "$1")
    .replace(/\\ell(?![a-zA-Z])/g, "ℓ")
    .replace(/\\tau(?![a-zA-Z])/g, "τ")
    .replace(/\\mathcal\{R\}/g, "R")
    .replace(/\\S(?![a-zA-Z])/g, "§")
    .replace(/\^\s*([†‡*§])/g, "$1")
    .replace(/\\footnote\{([^}]+)\}/g, " ($1)")
    .replace(/\\url\{([^}]+)\}/g, "$1")
    .replace(/\\IEEEPARstart\{([^}]+)\}\{([^}]+)\}/g, "$1$2")
    .replace(/\\frac\{([^}]+)\}\{([^}]+)\}/g, "($1)/($2)")
    .replace(/\{\s*\}/g, "")
    .replace(/[{}]/g, "")
    .replace(/\s+/g, " ");
}

function cleanMathText(raw: string): string {
  return cleanLatexText(
    raw
      .replace(/\\(?:left|right|bigl|bigr|Bigl|Bigr|big|Big)(?![a-zA-Z])/g, "")
      .replace(/\\quad/g, " ")
      .replace(/\\qquad/g, "  ")
      .replace(/\\,/g, "")
      .replace(/\\_/g, "_")
      .replace(/\^\\ast|\^\*/g, "*")
      .replace(/\^\\S/g, "§")
      .replace(/\^\\dagger/g, "†")
      .replace(/\^\\ddagger/g, "‡")
      .replace(/\\approx/g, "≈")
      .replace(/\\equiv/g, "≡")
      .replace(/\\sum/g, "∑")
      .replace(/\\prod/g, "∏")
      .replace(/\\min/g, "min")
      .replace(/\\max/g, "max")
  ).trim();
}

function parseInline(
  src: string,
  bibMap: Map<string, number>,
  refMap: Map<string, string>
): InlineToken[] {
  const tokens: InlineToken[] = [];
  let buf = "";
  const flush = () => {
    if (buf) {
      const cleaned = cleanLatexText(buf);
      if (cleaned) tokens.push({ type: "text", value: cleaned });
      buf = "";
    }
  };

  let i = 0;
  while (i < src.length) {
    // Inline math $...$
    if (src[i] === "$" && src[i - 1] !== "\\") {
      const end = src.indexOf("$", i + 1);
      if (end !== -1) {
        flush();
        tokens.push({ type: "math", value: cleanMathText(src.slice(i + 1, end)) });
        i = end + 1;
        continue;
      }
    }

    if (src[i] === "\\") {
      const rest = src.slice(i);
      const matchCmd = (name: string): [string, number] | null => {
        const prefix = `\\${name}{`;
        if (rest.startsWith(prefix)) {
          const [inner, next] = readBraced(src, i + prefix.length - 1);
          return [inner, next];
        }
        return null;
      };

      const bold = matchCmd("textbf");
      if (bold) {
        flush();
        tokens.push({ type: "bold", value: cleanMathText(bold[0].replace(/(?<!\\)\$/g, "")) });
        i = bold[1];
        continue;
      }
      const ital = matchCmd("emph") || matchCmd("textit");
      if (ital) {
        flush();
        tokens.push({ type: "italic", value: cleanMathText(ital[0].replace(/(?<!\\)\$/g, "")) });
        i = ital[1];
        continue;
      }
      const code = matchCmd("texttt");
      if (code) {
        flush();
        tokens.push({
          type: "code",
          value: code[0]
            .replace(/\\allowbreak\s*/g, "")
            .replace(/\\_/g, "_")
            .replace(/\\\{/g, "{")
            .replace(/\\\}/g, "}")
            .replace(/\\~/g, "~"),
        });
        i = code[1];
        continue;
      }
      const url = matchCmd("url");
      if (url) {
        flush();
        tokens.push({ type: "url", value: url[0].trim() });
        i = url[1];
        continue;
      }
      const cite = matchCmd("cite");
      if (cite) {
        flush();
        const keys = cite[0].split(",").map((k) => k.trim()).filter(Boolean);
        const nums = keys.map((k) => bibMap.get(k) ?? "?").join(", ");
        tokens.push({ type: "cite", keys, label: `[${nums}]` });
        i = cite[1];
        continue;
      }
      const ref = matchCmd("ref");
      if (ref) {
        flush();
        const lbl = ref[0].trim();
        let resolved = refMap.get(lbl) ?? lbl;
        const prev = tokens[tokens.length - 1];
        if (prev && prev.type === "text") {
          if (resolved.startsWith("Table ") && /(?:^|\s)Tables?\s+$/i.test(prev.value)) {
            resolved = resolved.slice(6);
          } else if (
            resolved.startsWith("Fig. ") &&
            /(?:^|\s)(?:Figs?\.|Figures?)\s+$/i.test(prev.value)
          ) {
            resolved = resolved.slice(5);
          }
        }
        tokens.push({ type: "ref", label: resolved });
        i = ref[1];
        continue;
      }
      const fn = matchCmd("footnote");
      if (fn) {
        buf += ` (${fn[0]})`;
        i = fn[1];
        continue;
      }
      const escaped = rest.match(/^\\([&%_$#{}])/);
      if (escaped) {
        buf += src.slice(i, i + 2);
        i += 2;
        continue;
      }
    }

    buf += src[i];
    i++;
  }
  flush();
  return tokens;
}

function splitRowCells(row: string): string[] {
  const cells: string[] = [];
  let cur = "";
  let depth = 0;
  for (let i = 0; i < row.length; i++) {
    if (row[i] === "\\" && row[i + 1] === "&") {
      cur += "\\&";
      i++;
      continue;
    }
    if (row[i] === "{") depth++;
    else if (row[i] === "}") depth = Math.max(0, depth - 1);
    if (row[i] === "&" && depth === 0) {
      cells.push(cur.trim());
      cur = "";
    } else {
      cur += row[i];
    }
  }
  cells.push(cur.trim());
  return cells;
}

function parseTableEnv(
  tex: string,
  tableNum: number,
  bibMap: Map<string, number>,
  refMap: Map<string, string>
): ParsedTable {
  const labelM = tex.match(/\\label\{([^}]+)\}/);
  const id = labelM ? labelM[1].trim() : `table-${tableNum}`;
  const capIdx = tex.indexOf("\\caption");
  let captionRaw = "";
  if (capIdx !== -1) {
    const braceStart = tex.indexOf("{", capIdx);
    if (braceStart !== -1) captionRaw = readBraced(tex, braceStart)[0];
  }

  const tabStart = tex.search(/\\begin\{tabular\}/);
  const tabEnd = tex.indexOf("\\end{tabular}");
  const headers: string[] = [];
  const rows: ParsedTable["rows"] = [];
  const footnotes: InlineToken[][] = [];

  if (tabStart !== -1 && tabEnd !== -1) {
    const bodyStart = tex.indexOf("}", tex.indexOf("{", tabStart) + 1);
    // skip column spec brace
    const firstSpecBrace = tex.indexOf("{", tex.indexOf("tabular", tabStart) + 7);
    const [, afterSpec] = readBraced(tex, firstSpecBrace);
    const inner = tex.slice(Math.max(afterSpec, bodyStart > afterSpec ? afterSpec : bodyStart), tabEnd);
    const rawLines = inner
      .replace(/\\toprule|\\bottomrule/g, "")
      .replace(/\\midrule/g, "\n__MIDRULE__\n")
      .split(/\\\\(?:\s*\[[^\]]*\])?/);

    let headerDone = false;
    for (const rawLine of rawLines) {
      const parts = rawLine.split("__MIDRULE__");
      for (let p = 0; p < parts.length; p++) {
        if (p > 0) {
          if (headerDone && rows.length > 0 && !rows[rows.length - 1].isDivider) {
            rows.push({ isDivider: true, cells: [] });
          }
        }
        const line = parts[p].replace(/\s+/g, " ").trim();
        if (!line) continue;

        if (line.startsWith("\\multicolumn")) {
          const mcMatch = line.match(/^\\multicolumn\{(\d+)\}\{[^}]+\}/);
          const colSpan = mcMatch ? Number(mcMatch[1]) : 1;
          const bracePos = line.indexOf("{", line.indexOf("}") + 1);
          const nextBrace = line.indexOf("{", line.indexOf("}", bracePos + 1) + 1);
          const content = nextBrace !== -1 ? readBraced(line, nextBrace)[0] : line;
          if (/footnotesize|\\ast|\\dagger|\\ddagger|\\S/.test(content) && headerDone && rows.length > 2) {
            footnotes.push(parseInline(content.replace(/\\footnotesize\s*/g, ""), bibMap, refMap));
          } else if (colSpan >= 3) {
            rows.push({ groupLabel: cleanLatexText(content), cells: [] });
          }
          continue;
        }

        const cells = splitRowCells(line).map((c) => cleanLatexText(c.replace(/\$/g, "")));
        if (!headerDone && cells.length >= 2) {
          headers.push(...cells);
          headerDone = true;
        } else if (cells.length >= 2) {
          const isBoldRow = line.startsWith("\\textbf{") || /Overall|Pooled/i.test(cells[0]);
          rows.push({ isBoldRow, cells });
        }
      }
    }
  }

  return {
    id,
    number: tableNum,
    caption: parseInline(captionRaw, bibMap, refMap),
    headers,
    rows,
    footnotes,
  };
}

function expandInputs(tex: string, baseDir: string): string {
  return tex.replace(/\\input\{([^}]+)\}/g, (_, rel: string) => {
    const file = rel.endsWith(".tex") ? rel : `${rel}.tex`;
    const full = path.join(baseDir, file);
    if (!fs.existsSync(full)) return "";
    if (file.includes("figures/architecture")) {
      return "\n[[ARCH_FIGURE]]\n";
    }
    if (file.includes("figures/live_closed_loop_chart")) {
      return "\n[[FIG_LIVE_CLOSED_LOOP]]\n";
    }
    if (file.includes("figures/operator_error_curve")) {
      return "\n[[FIG_OPERATOR_CURVE]]\n";
    }
    return "\n" + stripLatexComments(fs.readFileSync(full, "utf8")) + "\n";
  });
}

function parseListItems(block: string, bibMap: Map<string, number>, refMap: Map<string, string>): InlineToken[][] {
  // split only on top-level \item
  const items: string[] = [];
  let depth = 0;
  let lastIdx = -1;
  let i = 0;
  while (i < block.length) {
    if (block.slice(i).startsWith("\\begin{itemize}") || block.slice(i).startsWith("\\begin{enumerate}")) {
      depth++;
      i += 15;
      continue;
    }
    if (block.slice(i).startsWith("\\end{itemize}") || block.slice(i).startsWith("\\end{enumerate}")) {
      depth = Math.max(0, depth - 1);
      i += 13;
      continue;
    }
    if (depth === 0 && block.slice(i).startsWith("\\item") && !/[a-zA-Z]/.test(block[i + 5] || "")) {
      if (lastIdx !== -1) items.push(block.slice(lastIdx, i).trim());
      lastIdx = i + 5;
      i += 5;
      continue;
    }
    i++;
  }
  if (lastIdx !== -1) items.push(block.slice(lastIdx).trim());
  return items
    .map((item) => item.replace(/\\begin\{(itemize|enumerate)\}|\\end\{(itemize|enumerate)\}/g, " ").replace(/\\item\b/g, " • "))
    .map((item) => parseInline(item, bibMap, refMap))
    .filter((toks) => toks.length > 0);
}

export function loadParsedPaper(variant: PaperVariant = "full"): ParsedPaper {
  const root = paperRoot(variant);
  const mainTex = stripLatexComments(fs.readFileSync(path.join(root, "main.tex"), "utf8"));
  const bibRaw = fs.readFileSync(path.join(root, "references.bib"), "utf8");
  const allBib = parseBib(bibRaw);

  // Extract metadata from main.tex
  const titleIdx = mainTex.indexOf("\\title{");
  const title = titleIdx !== -1 ? cleanLatexText(readBraced(mainTex, titleIdx + 6)[0]) : "GuardMAS";
  const kwMatch = mainTex.match(/\\begin\{IEEEkeywords\}([\s\S]*?)\\end\{IEEEkeywords\}/);
  const keywords = kwMatch ? cleanLatexText(kwMatch[1]) : "";

  const absRaw = stripLatexComments(fs.readFileSync(path.join(root, "sections/00_abstract.tex"), "utf8"));
  const absMatch = absRaw.match(/\\begin\{abstract\}([\s\S]*?)\\end\{abstract\}/);
  const absBody = absMatch ? absMatch[1] : absRaw;

  // Assemble document body in exact main.tex order
  // Note: paper_tdsc/sections/06_results.tex includes its own \section{Results and Discussion}
  const bodyOrder =
    variant === "tdsc"
      ? [
          "sections/01_introduction.tex",
          "sections/02_related_work.tex",
          "sections/03_threat_model.tex",
          "sections/04_methodology.tex",
          "sections/05_experiments.tex",
          "sections/06_results.tex",
          "sections/07_conclusion.tex",
        ]
      : [
          "sections/01_introduction.tex",
          "sections/02_related_work.tex",
          "sections/03_threat_model.tex",
          "sections/04_methodology.tex",
          "sections/05_experiments.tex",
          "__SECTION_RESULTS__",
          "sections/06_results.tex",
          "sections/07_conclusion.tex",
        ];

  let combined = "";
  let latestMtime = 0;
  for (const item of bodyOrder) {
    if (item === "__SECTION_RESULTS__") {
      combined += "\n\\section{Results and Discussion}\n";
      continue;
    }
    const p = path.join(root, item);
    if (!fs.existsSync(p)) continue;
    const st = fs.statSync(p);
    latestMtime = Math.max(latestMtime, st.mtimeMs);
    combined += "\n" + expandInputs(stripLatexComments(fs.readFileSync(p, "utf8")), root) + "\n";
  }

  // First pass: assign IEEE-style sequential citation numbers based on order of first appearance
  const fullForCites = absBody + "\n" + combined;
  const bibByKey = new Map(allBib.map((b) => [b.key, b]));
  const bibMap = new Map<string, number>();
  const usedRefs: BibEntry[] = [];
  const citeRegex = /\\cite\{([^}]+)\}/g;
  let cm: RegExpExecArray | null;
  while ((cm = citeRegex.exec(fullForCites)) !== null) {
    for (const k of cm[1].split(",").map((x) => x.trim()).filter(Boolean)) {
      if (!bibMap.has(k) && bibByKey.has(k)) {
        const entry = bibByKey.get(k)!;
        const num = usedRefs.length + 1;
        bibMap.set(k, num);
        usedRefs.push({ ...entry, number: num });
      }
    }
  }

  // First pass: build \ref label map
  const refMap = new Map<string, string>();
  let sCount = 0;
  let tCount = 0;
  const secLabelRe = /\\section\{([^}]+)\}(?:\s*\\label\{([^}]+)\})?|\\subsection\{([^}]+)\}(?:\s*\\label\{([^}]+)\})?|\\begin\{table\*?\}([\s\S]*?)\\end\{table\*?\}/g;
  let subCount = 0;
  let rm: RegExpExecArray | null;
  while ((rm = secLabelRe.exec(combined)) !== null) {
    if (rm[1]) {
      sCount++;
      subCount = 0;
      if (rm[2]) refMap.set(rm[2], `§${sCount}`);
    } else if (rm[3]) {
      subCount++;
      if (rm[4]) refMap.set(rm[4], `§${sCount}.${subCount}`);
    } else if (rm[5]) {
      tCount++;
      const lm = rm[5].match(/\\label\{([^}]+)\}/);
      if (lm) refMap.set(lm[1], `Table ${tCount}`);
    }
  }
  refMap.set("fig:guardmas_architecture", "Fig. 1");
  refMap.set("fig:live_closed_loop_chart", "Fig. 2");
  refMap.set("fig:operator_error_curve", "Fig. 3");

  // Parse abstract paragraphs
  const abstract = absBody
    .split(/\n\s*\n/)
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => parseInline(p, bibMap, refMap));

  // Parse body blocks cleanly via sequential scanner
  const blocks: PaperBlock[] = [];
  let secNum = 0;
  let subNum = 0;
  let tblNum = 0;
  let eqNum = 0;
  let thmNum = 0;
  let defNum = 0;
  let lemNum = 0;
  let algNum = 0;

  const envNames = ["table*", "table", "equation", "equation*", "definition", "theorem", "lemma", "proof", "algorithm", "itemize", "enumerate"];
  let pos = 0;
  const text = combined;

  const flushParagraphs = (chunk: string) => {
    const cleanedChunk = chunk.replace(/\\label\{[^}]+\}/g, "").replace(/\\noindent\s*/g, "");
    for (const rawPara of cleanedChunk.split(/\n\s*\n/)) {
      const p = rawPara.trim();
      if (!p) continue;
      if (p === "[[ARCH_FIGURE]]") {
        blocks.push({
          type: "figure",
          id: "fig:guardmas_architecture",
          number: 1,
          caption:
            "Four-layer GuardMAS architecture: (1) Dynamic Taint Tracking + Trusted Slot Registry (R_slot), (2) Monotonic Capability Attenuation (C'_j, β_j), (3) Zero-Trust PEP Gatekeeper (11.8 µs kernel check), and (4) Risk-Stratified Action Staging (78→18 folded cards, ≤35-word diff cards, single-use grant ΔC). Source TikZ figure is in figures/architecture.tex.",
        });
        continue;
      }
      if (p === "[[FIG_LIVE_CLOSED_LOOP]]") {
        blocks.push({
          type: "figure",
          id: "fig:live_closed_loop_chart",
          number: 2,
          imageUrl: "/paper/figures/live_closed_loop_chart.png",
          caption:
            "Live closed-loop multi-turn AgentDojo results (N=261 verbatim traces) with 95% Wilson score confidence intervals. Across all three models, GuardMAS eliminates out-of-scope autonomous exploitation (0/78, 0.0%, upper CI 4.7% pooled) while preserving 69.4% pooled benign write utility (127/183). Source TikZ figure is in figures/live_closed_loop_chart.tex.",
        });
        continue;
      }
      if (p === "[[FIG_OPERATOR_CURVE]]") {
        blocks.push({
          type: "figure",
          id: "fig:operator_error_curve",
          number: 3,
          imageUrl: "/paper/figures/operator_error_curve.png",
          caption:
            "Parametric sensitivity of residual Attack Success Rate ASR_staged(ε) = ⌈93 · ε⌉ / 629 across supervisory false-approval rates ε ∈ [0%, 20%], compared against unassisted baselines on the 629 standard AgentDojo task-attack pairings. Source TikZ figure is in figures/operator_error_curve.tex.",
        });
        continue;
      }
      if (p.startsWith("\\paragraph{")) {
        const [ptitle, after] = readBraced(p, 10);
        blocks.push({
          type: "paragraph_head",
          title: cleanLatexText(ptitle),
          body: parseInline(p.slice(after).trim(), bibMap, refMap),
        });
        continue;
      }
      const toks = parseInline(p, bibMap, refMap);
      if (toks.length > 0) {
        blocks.push({ type: "paragraph", tokens: toks });
      }
    }
  };

  while (pos < text.length) {
    // Find earliest structural token
    let nextIdx = text.length;
    let nextKind = "";

    const secI = text.indexOf("\\section{", pos);
    if (secI !== -1 && secI < nextIdx) { nextIdx = secI; nextKind = "section"; }

    const subI = text.indexOf("\\subsection{", pos);
    if (subI !== -1 && subI < nextIdx) { nextIdx = subI; nextKind = "subsection"; }

    for (const env of envNames) {
      const marker = `\\begin{${env}}`;
      const ei = text.indexOf(marker, pos);
      if (ei !== -1 && ei < nextIdx) {
        nextIdx = ei;
        nextKind = `env:${env}`;
      }
    }

    if (nextIdx > pos) {
      flushParagraphs(text.slice(pos, nextIdx));
    }

    if (nextIdx >= text.length) break;

    if (nextKind === "section") {
      const [stitle, after] = readBraced(text, nextIdx + 8);
      secNum++;
      subNum = 0;
      blocks.push({
        type: "section",
        id: `sec-${secNum}`,
        number: secNum,
        title: cleanLatexText(stitle),
      });
      pos = after;
      continue;
    }

    if (nextKind === "subsection") {
      const [stitle, after] = readBraced(text, nextIdx + 11);
      subNum++;
      blocks.push({
        type: "subsection",
        id: `sec-${secNum}-${subNum}`,
        label: `${secNum}.${subNum}`,
        title: cleanLatexText(stitle),
      });
      pos = after;
      continue;
    }

    if (nextKind.startsWith("env:")) {
      const env = nextKind.slice(4);
      const startMarker = `\\begin{${env}}`;
      const endMarker = `\\end{${env}}`;
      // Match nested same-named environments
      let depth = 0;
      let scan = nextIdx;
      let endIdx = -1;
      while (scan < text.length) {
        const nextOpen = text.indexOf(startMarker, scan);
        const nextClose = text.indexOf(endMarker, scan);
        if (nextClose === -1) break;
        if (nextOpen !== -1 && nextOpen < nextClose) {
          depth++;
          scan = nextOpen + startMarker.length;
        } else {
          depth--;
          if (depth === 0) {
            endIdx = nextClose;
            break;
          }
          scan = nextClose + endMarker.length;
        }
      }
      if (endIdx === -1) {
        pos = nextIdx + startMarker.length;
        continue;
      }
      const envBody = text.slice(nextIdx + startMarker.length, endIdx);
      pos = endIdx + endMarker.length;

      if (env === "table" || env === "table*") {
        tblNum++;
        blocks.push({ type: "table", table: parseTableEnv(envBody, tblNum, bibMap, refMap) });
      } else if (env === "equation" || env === "equation*") {
        eqNum++;
        blocks.push({
          type: "equation",
          number: eqNum,
          latex: cleanMathText(
            envBody
              .replace(/\\begin\{(?:gathered|aligned|cases)\}|\\end\{(?:gathered|aligned|cases)\}/g, " ")
              .replace(/\\\\(?:\s*\[[^\]]*\])?/g, " ; ")
              .replace(/(?<!\\)&/g, " ")
          ),
        });
      } else if (env === "itemize" || env === "enumerate") {
        blocks.push({
          type: "list",
          ordered: env === "enumerate",
          items: parseListItems(envBody, bibMap, refMap),
        });
      } else if (env === "definition" || env === "theorem" || env === "lemma" || env === "proof" || env === "algorithm") {
        let optTitle = "";
        let content = envBody.trim();
        if (content.startsWith("[")) {
          const closeB = content.indexOf("]");
          if (closeB !== -1) {
            optTitle = cleanLatexText(content.slice(1, closeB));
            content = content.slice(closeB + 1).trim();
          }
        }
        const kindMap: Record<string, "Definition" | "Theorem" | "Lemma" | "Proof" | "Algorithm"> = {
          definition: "Definition",
          theorem: "Theorem",
          lemma: "Lemma",
          proof: "Proof",
          algorithm: "Algorithm",
        };
        const num =
          env === "theorem"
            ? ++thmNum
            : env === "definition"
              ? ++defNum
              : env === "lemma"
                ? ++lemNum
                : env === "algorithm"
                  ? ++algNum
                  : undefined;
        content = content
          .replace(/\\caption\{([^}]+)\}/g, (_, c: string) => {
            if (!optTitle) optTitle = cleanLatexText(c);
            return "";
          })
          .replace(/\\begin\{algorithmic\}(?:\[[^\]]*\])?|\\end\{algorithmic\}/g, "")
          .replace(/\\STATE\s*/g, "\n• ")
          .replace(/\\REQUIRE\s*/g, "Require: ")
          .replace(/\\ENSURE\s*/g, "Ensure: ")
          .replace(/\\RETURN\s*/g, "return ")
          .replace(/\\IF\{([^}]+)\}/g, "if $1 then")
          .replace(/\\ELSE/g, "else")
          .replace(/\\ENDIF/g, "end if")
          .replace(/\\FOR\{([^}]+)\}/g, "for $1 do")
          .replace(/\\ENDFOR/g, "end for")
          .replace(/\\label\{[^}]+\}/g, "");
        blocks.push({
          type: "env_box",
          kind: kindMap[env],
          number: num,
          title: optTitle || undefined,
          body: parseInline(content, bibMap, refMap),
        });
      }
      continue;
    }
  }

  const isTdsc = variant === "tdsc";
  return {
    variant,
    variantLabel: isTdsc
      ? "IEEE TDSC Compact Draft (≤12p + supplementary.tex)"
      : "Full Manuscript (~18p · arXiv / C&S)",
    estimatedPages: isTdsc ? "≤12 pages target (journal)" : "~18 pages (full)",
    title,
    author: "Rasool Ostovari",
    affiliation: isTdsc
      ? "Department of Computer Science and Engineering, Shiraz University, International Division, Shiraz, Iran"
      : "Department of Computer Science and Engineering, Shiraz University, International Division, Shiraz, Iran · National Elites Foundation of Iran",
    email: "rasool.ostovari@hafez.shirazu.ac.ir",
    keywords,
    abstract,
    blocks,
    references: usedRefs,
    tableCount: tblNum,
    sectionCount: secNum,
    updatedAtIso: latestMtime ? new Date(latestMtime).toISOString() : new Date().toISOString(),
    overleafZipUrl: isTdsc
      ? "/paper/GuardMAS_TDSC_Overleaf_Package.zip"
      : "/paper/GuardMAS_Overleaf_Package.zip",
    overleafZipName: isTdsc
      ? "GuardMAS_TDSC_Overleaf_Package.zip"
      : "GuardMAS_Overleaf_Package.zip",
  };
}
