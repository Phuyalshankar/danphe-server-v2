/**
 * siso_web_binder.ts — Ultra-Lean Zero-JSON SISO Table & KPI UI Binder
 *
 * Generic component engine replacing per-page innerHTML + fetch('/api/...') boilerplate:
 *   - Decodes 'D','R' Binary Row arrays using field descriptors (zero JSON serialization!)
 *   - Computes live KPI totals cleanly on decoded binary rows
 *   - Renders XSS-safe escaped HTML tables & KPI strip for browser mount OR SSR
 */

import { ValType, fieldIdFor } from './reg_symbols';
import { DecodedDbField } from './wire_codec';
import { decodeTypedVal } from './db_pool_bridge';

export interface SisoColSpec {
  key: string;
  label: string;
  type: ValType;
  prefix?: string;
}

export function escHtml(s: string): string {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]!;
    if (ch === '&') out += '&amp;';
    else if (ch === '<') out += '&lt;';
    else if (ch === '>') out += '&gt;';
    else if (ch === '"') out += '&quot;';
    else out += ch;
  }
  return out;
}

export function decodeBinaryRowsToRecords(
  rows: DecodedDbField[][],
  cols: SisoColSpec[]
): Array<Record<string, unknown>> {
  const idToCol = new Map<number, SisoColSpec>();
  for (const c of cols) idToCol.set(fieldIdFor(c.key), c);

  const out: Array<Record<string, unknown>> = [];
  for (const r of rows) {
    const rec: Record<string, unknown> = {};
    for (const f of r) {
      const spec = idToCol.get(f.fieldId);
      if (!spec) continue;
      rec[spec.key] = decodeTypedVal(f.valType, f.valBytes);
    }
    out.push(rec);
  }
  return out;
}

export function renderSisoKpiHtml(
  items: Array<{ label: string; value: string; toneClass?: string }>
): string {
  let html = '<div class="erp-kpi-grid">';
  for (const it of items) {
    const tone = it.toneClass ?? 'text-white';
    html += `<div class="school-kpi"><span class="text-xs uppercase font-bold text-slate-400">${escHtml(it.label)}</span>` +
            `<b class="text-lg ${escHtml(tone)}">${escHtml(it.value)}</b></div>`;
  }
  return html + '</div>';
}

export function renderSisoTableHtml(
  entityName: string,
  cols: SisoColSpec[],
  records: Array<Record<string, unknown>>,
  actionLabel?: string,
  actionOpName?: string
): string {
  let html = '<div class="sch-table-wrap"><table class="sch-table" data-siso-entity="' + escHtml(entityName) + '"><thead><tr>';
  for (const c of cols) html += `<th>${escHtml(c.label)}</th>`;
  if (actionLabel) html += '<th>Action</th>';
  html += '</tr></thead><tbody>';

  for (let idx = 0; idx < records.length; idx++) {
    const r = records[idx]!;
    html += '<tr>';
    for (const c of cols) {
      const raw = r[c.key];
      const txt = (c.prefix ?? '') + (raw === undefined || raw === null ? '' : String(raw));
      html += `<td>${escHtml(txt)}</td>`;
    }
    if (actionLabel) {
      html += `<td><button type="button" data-siso-act="${escHtml(actionOpName ?? 'ACT_SAVE')}" data-siso-row="${idx}">${escHtml(actionLabel)}</button></td>`;
    }
    html += '</tr>';
  }
  return html + '</tbody></table></div>';
}
