/** Minimal RFC 4180 reader: quoted fields, "" escapes, CRLF or LF, blank lines skipped. */
export function parseCsv(text: string): string[][] {
  const src = text.replace(/^﻿/, "");
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  const endRow = () => {
    row.push(field);
    field = "";
    if (row.some((c) => c.trim() !== "")) rows.push(row);
    row = [];
  };
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (quoted) {
      if (c === '"' && src[i + 1] === '"') {
        field += '"';
        i++;
      } else if (c === '"') quoted = false;
      else field += c;
    } else if (c === '"' && field === "") quoted = true;
    else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n") endRow();
    else if (c === "\r") {
      if (src[i + 1] === "\n") i++;
      endRow();
    } else field += c;
  }
  if (field !== "" || row.length > 0) endRow();
  return rows;
}

export interface ImportContact {
  email: string;
  data?: Record<string, unknown>;
  subscribed?: boolean;
}

/** Header row must have an `email` column. Every other non-empty column goes into `data`. */
export function contactsFromCsv(text: string): ImportContact[] {
  const rows = parseCsv(text);
  const header = (rows[0] ?? []).map((h) => h.trim());
  const emailIdx = header.findIndex((h) => h.toLowerCase() === "email");
  if (emailIdx === -1) throw new Error("CSV needs a header row with an `email` column.");
  const out: ImportContact[] = [];
  for (const cells of rows.slice(1)) {
    const email = (cells[emailIdx] ?? "").trim();
    if (!email) continue;
    const data: Record<string, unknown> = {};
    header.forEach((name, i) => {
      const v = (cells[i] ?? "").trim();
      if (i !== emailIdx && name && v !== "") data[name] = v;
    });
    out.push(Object.keys(data).length ? { email, data } : { email });
  }
  return out;
}

/** JSON import: an array (or `{ "contacts": [...] }`) of email strings or `{ email, data?, subscribed? }`. */
export function contactsFromJson(text: string): ImportContact[] {
  const parsed = JSON.parse(text) as unknown;
  const list = Array.isArray(parsed) ? parsed : (parsed as { contacts?: unknown } | null)?.contacts;
  if (!Array.isArray(list)) throw new Error('JSON import needs an array of contacts, or { "contacts": [...] }.');
  return list.map((c, i) => {
    if (typeof c === "string") return { email: c };
    if (c && typeof c === "object" && typeof (c as ImportContact).email === "string") return c as ImportContact;
    throw new Error(`Contact at index ${i} has no email.`);
  });
}
