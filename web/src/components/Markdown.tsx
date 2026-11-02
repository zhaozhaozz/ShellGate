import type { ReactNode } from "react";

// Markdown renders the subset of Markdown used by our docs (the shell-policy
// rule guide): headings, paragraphs, fenced code, tables, block quotes,
// lists, rules, inline code and bold. Code blocks get a copy button. It is
// deliberately small instead of a dependency; unknown syntax shows as text.

type Block =
  | { t: "h"; level: number; text: string }
  | { t: "p"; text: string }
  | { t: "code"; lang: string; text: string }
  | { t: "table"; head: string[]; rows: string[][] }
  | { t: "quote"; text: string }
  | { t: "list"; ordered: boolean; items: { indent: number; text: string }[] }
  | { t: "hr" };

const LIST = /^(\s*)([-*]|\d+\.)\s+(.*)$/;

// joinLines merges hard-wrapped lines: no space between CJK text, a space
// between two Latin words.
function joinLines(lines: string[]): string {
  return lines.reduce((acc, l) => (acc && /[A-Za-z0-9,.;:)]$/.test(acc) && /^[A-Za-z0-9(`*]/.test(l) ? `${acc} ${l}` : acc + l), "");
}

function cells(line: string): string[] {
  return line.trim().replace(/^\|/, "").replace(/\|$/, "").split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, "|"));
}

export function parseMarkdown(src: string): Block[] {
  const lines = src.replace(/\r\n/g, "\n").split("\n");
  const out: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }
    const fence = line.match(/^```(\S*)/);
    if (fence) {
      const body: string[] = [];
      for (i++; i < lines.length && !lines[i].startsWith("```"); i++) body.push(lines[i]);
      out.push({ t: "code", lang: fence[1], text: body.join("\n") });
      i++;
      continue;
    }
    const h = line.match(/^(#{1,4})\s+(.*)$/);
    if (h) { out.push({ t: "h", level: h[1].length, text: h[2] }); i++; continue; }
    if (/^-{3,}\s*$/.test(line)) { out.push({ t: "hr" }); i++; continue; }
    if (line.trimStart().startsWith("|")) {
      const rows: string[][] = [];
      for (; i < lines.length && lines[i].trimStart().startsWith("|"); i++) rows.push(cells(lines[i]));
      const body = rows.slice(1).filter((r) => !r.every((c) => /^:?-+:?$/.test(c)));
      out.push({ t: "table", head: rows[0], rows: body });
      continue;
    }
    if (line.startsWith(">")) {
      const body: string[] = [];
      for (; i < lines.length && lines[i].startsWith(">"); i++) body.push(lines[i].replace(/^>\s?/, ""));
      out.push({ t: "quote", text: joinLines(body) });
      continue;
    }
    if (LIST.test(line)) {
      const items: { indent: number; text: string }[] = [];
      const ordered = /^\s*\d+\./.test(line);
      for (; i < lines.length && lines[i].trim(); i++) {
        const m = lines[i].match(LIST);
        if (m) items.push({ indent: Math.floor(m[1].length / 2), text: m[3] });
        else if (items.length) items[items.length - 1].text = joinLines([items[items.length - 1].text, lines[i].trim()]);
      }
      out.push({ t: "list", ordered, items });
      continue;
    }
    const body: string[] = [];
    for (; i < lines.length && lines[i].trim() && !/^(```|#{1,4}\s|>|\|)/.test(lines[i]) && !LIST.test(lines[i]); i++) body.push(lines[i].trim());
    out.push({ t: "p", text: joinLines(body) });
  }
  return out;
}

function inline(text: string): ReactNode[] {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/g).map((part, k) => {
    if (part.startsWith("`") && part.endsWith("`") && part.length > 1) return <code key={k}>{part.slice(1, -1)}</code>;
    if (part.startsWith("**") && part.endsWith("**") && part.length > 3) return <b key={k}>{part.slice(2, -2)}</b>;
    return part;
  });
}

export function headingId(text: string): string { return "md-" + text.replace(/\s+/g, "-"); }

export function Markdown({ source, onCopy }: { source: string; onCopy: (text: string) => void }) {
  return (
    <div className="md">
      {parseMarkdown(source).map((b, k) => {
        switch (b.t) {
          case "h": {
            const Tag = (["h2", "h2", "h3", "h4"] as const)[b.level - 1];
            return <Tag key={k} id={headingId(b.text)}>{inline(b.text)}</Tag>;
          }
          case "p": return <p key={k}>{inline(b.text)}</p>;
          case "hr": return <hr key={k} />;
          case "quote": return <blockquote key={k}>{inline(b.text)}</blockquote>;
          case "code":
            return (
              <div key={k} className="md-code">
                <button className="btn sm" onClick={() => onCopy(b.text)}>复制</button>
                <pre>{b.text}</pre>
              </div>
            );
          case "table":
            return (
              <div key={k} className="tbl-wrap">
                <table><thead><tr>{b.head.map((c, j) => <th key={j}>{inline(c)}</th>)}</tr></thead>
                  <tbody>{b.rows.map((r, j) => <tr key={j}>{r.map((c, n) => <td key={n}>{inline(c)}</td>)}</tr>)}</tbody></table>
              </div>
            );
          case "list": {
            const Tag = b.ordered ? "ol" : "ul";
            return <Tag key={k}>{b.items.map((it, j) => <li key={j} style={it.indent ? { marginLeft: it.indent * 18 } : undefined}>{inline(it.text)}</li>)}</Tag>;
          }
        }
      })}
    </div>
  );
}
