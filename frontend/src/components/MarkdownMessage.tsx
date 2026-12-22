// ============================================================================
// MarkdownMessage — dependency-free markdown renderer for AI chat responses
// ============================================================================
// Renders the subset of markdown that Gemini / the Sovereign engine emit:
//   • headings (#..####), horizontal rules
//   • **bold**, *italic*, `code`, [links](url), $inline math$, $$block math$$
//   • fenced code blocks ```lang
//   • GFM tables with column alignment
//   • nested ordered / unordered lists, blockquotes
//
// Written without react-markdown so the bundle stays small and the Vercel
// build has no extra dependency to resolve.
// ============================================================================

import React from 'react'

// ---------------------------------------------------------------------------
// Inline parsing
// ---------------------------------------------------------------------------
// NOTE: the source is kept as a string and every renderInline() call builds its
// own RegExp. A shared /g regex would have its lastIndex mutated by the nested
// recursive calls below, which makes the outer loop spin forever.
const INLINE_SOURCE = [
  '(`[^`\\n]+`)', // 1 code span
  '(\\*\\*[^*\\n]+\\*\\*)', // 2 bold
  '(__[^_\\n]+__)', // 3 bold
  '(\\$\\$[^$]+\\$\\$)', // 4 block math inline
  '(\\$[^$\\n]+\\$)', // 5 inline math
  '(\\*[^*\\n]+\\*)', // 6 italic
  '(\\[[^\\]\\n]+\\]\\([^)\\n]+\\))', // 7 link
  '(<br\\s*/?>)', // 8 <br> — Gemini emits these inside table cells
].join('|')

export function renderInline(text: string, keyPrefix = 'in'): React.ReactNode[] {
  const out: React.ReactNode[] = []
  const re = new RegExp(INLINE_SOURCE, 'g')
  let last = 0
  let n = 0
  let m: RegExpExecArray | null

  const pushText = (t: string) => {
    if (t) out.push(t)
  }

  while ((m = re.exec(text)) !== null) {
    if (m[0].length === 0) {
      re.lastIndex++
      continue
    }
    pushText(text.slice(last, m.index))
    const token = m[0]
    const key = `${keyPrefix}-${n++}`

    if (m[1]) {
      out.push(
        <code
          key={key}
          className="border border-[#e5e5e5] bg-[#faf9f5] px-1 py-0.5 font-mono text-[11px] text-secondary"
        >
          {token.slice(1, -1)}
        </code>,
      )
    } else if (m[2] || m[3]) {
      out.push(
        <strong key={key} className="font-bold text-secondary">
          {renderInline(token.slice(2, -2), key)}
        </strong>,
      )
    } else if (m[4] || m[5]) {
      const inner = m[4] ? token.slice(2, -2) : token.slice(1, -1)
      out.push(
        <span
          key={key}
          className="whitespace-nowrap font-mono text-[12px] italic text-primary"
        >
          {inner}
        </span>,
      )
    } else if (m[6]) {
      out.push(
        <em key={key} className="italic">
          {renderInline(token.slice(1, -1), key)}
        </em>,
      )
    } else if (m[8]) {
      out.push(<br key={key} />)
    } else if (m[7]) {
      const linkMatch = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(token)
      const label = linkMatch ? linkMatch[1] : token
      const href = linkMatch ? linkMatch[2] : '#'
      const safeHref = /^(https?:|mailto:|#|\/)/i.test(href) ? href : '#'
      out.push(
        <a
          key={key}
          href={safeHref}
          target="_blank"
          rel="noreferrer noopener"
          className="underline decoration-primary/60 hover:text-primary"
        >
          {renderInline(label, key)}
        </a>,
      )
    }
    last = m.index + token.length
  }
  pushText(text.slice(last))
  return out
}

// ---------------------------------------------------------------------------
// Block parsing
// ---------------------------------------------------------------------------
interface ListItem {
  text: string
  level: number
  ordered: boolean
  children: ListItem[]
}

type Block =
  | { type: 'heading'; level: number; text: string }
  | { type: 'hr' }
  | { type: 'code'; lang: string; code: string }
  | { type: 'table'; align: Array<'left' | 'center' | 'right' | null>; header: string[]; rows: string[][] }
  | { type: 'list'; ordered: boolean; items: ListItem[] }
  | { type: 'quote'; text: string }
  | { type: 'paragraph'; text: string }

const UL_RE = /^(\s*)[-*+•]\s+(.*)$/
const OL_RE = /^(\s*)(\d+)[.)]\s+(.*)$/
const HR_RE = /^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/
const HEADING_RE = /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/
const TABLE_ALIGN_RE = /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$/
const QUOTE_RE = /^\s*>\s?(.*)$/
const FENCE_RE = /^\s*```(\w*)\s*$/

function splitTableRow(line: string): string[] {
  let row = line.trim()
  if (row.startsWith('|')) row = row.slice(1)
  if (row.endsWith('|')) row = row.slice(0, -1)
  return row.split('|').map((c) => c.trim())
}

function parseBlocks(source: string): Block[] {
  const lines = source.replace(/\r\n/g, '\n').split('\n')
  const blocks: Block[] = []
  let i = 0

  while (i < lines.length) {
    const line = lines[i]

    // blank
    if (!line.trim()) {
      i++
      continue
    }

    // fenced code
    const fence = FENCE_RE.exec(line)
    if (fence) {
      const lang = fence[1] || ''
      const codeLines: string[] = []
      i++
      while (i < lines.length && !/^\s*```\s*$/.test(lines[i])) {
        codeLines.push(lines[i])
        i++
      }
      i++ // closing fence
      blocks.push({ type: 'code', lang, code: codeLines.join('\n') })
      continue
    }

    // heading
    const heading = HEADING_RE.exec(line)
    if (heading) {
      blocks.push({ type: 'heading', level: heading[1].length, text: heading[2] })
      i++
      continue
    }

    // horizontal rule
    if (HR_RE.test(line)) {
      blocks.push({ type: 'hr' })
      i++
      continue
    }

    // table
    if (line.includes('|') && i + 1 < lines.length && TABLE_ALIGN_RE.test(lines[i + 1])) {
      const header = splitTableRow(line)
      const align = splitTableRow(lines[i + 1]).map((cell) => {
        const left = cell.startsWith(':')
        const right = cell.endsWith(':')
        if (left && right) return 'center' as const
        if (right) return 'right' as const
        if (left) return 'left' as const
        return null
      })
      const rows: string[][] = []
      i += 2
      while (i < lines.length && lines[i].includes('|') && lines[i].trim()) {
        rows.push(splitTableRow(lines[i]))
        i++
      }
      blocks.push({ type: 'table', align, header, rows })
      continue
    }

    // blockquote
    if (QUOTE_RE.test(line)) {
      const quoteLines: string[] = []
      while (i < lines.length && QUOTE_RE.test(lines[i])) {
        quoteLines.push((QUOTE_RE.exec(lines[i]) as RegExpExecArray)[1])
        i++
      }
      blocks.push({ type: 'quote', text: quoteLines.join('\n') })
      continue
    }

    // list
    if (UL_RE.test(line) || OL_RE.test(line)) {
      const items: ListItem[] = []
      const orderedRoot = OL_RE.test(line) && !UL_RE.test(line)
      while (i < lines.length) {
        const cur = lines[i]
        if (!cur.trim()) break
        const ul = UL_RE.exec(cur)
        const ol = OL_RE.exec(cur)
        if (!ul && !ol) {
          // continuation line of the previous item
          if (items.length && /^\s{2,}\S/.test(cur)) {
            items[items.length - 1].text += ' ' + cur.trim()
            i++
            continue
          }
          break
        }
        const indent = (ul ? ul[1] : ol![1]).length
        const text = ul ? ul[2] : ol![3]
        items.push({
          text,
          level: Math.min(Math.floor(indent / 2), 4),
          ordered: Boolean(ol),
          children: [],
        })
        i++
      }
      blocks.push({ type: 'list', ordered: orderedRoot, items })
      continue
    }

    // paragraph — gather until a blank line or another block starter
    const paraLines: string[] = []
    while (
      i < lines.length &&
      lines[i].trim() &&
      !FENCE_RE.test(lines[i]) &&
      !HEADING_RE.test(lines[i]) &&
      !HR_RE.test(lines[i]) &&
      !QUOTE_RE.test(lines[i]) &&
      !UL_RE.test(lines[i]) &&
      !OL_RE.test(lines[i]) &&
      !(
        lines[i].includes('|') &&
        i + 1 < lines.length &&
        TABLE_ALIGN_RE.test(lines[i + 1])
      )
    ) {
      paraLines.push(lines[i].trim())
      i++
    }
    if (paraLines.length) {
      blocks.push({ type: 'paragraph', text: paraLines.join(' ') })
    } else {
      // Fallback: consume the line so we can never loop forever
      blocks.push({ type: 'paragraph', text: lines[i].trim() })
      i++
    }
  }

  return blocks
}

// ---------------------------------------------------------------------------
// List tree building (indent levels → nested children)
// ---------------------------------------------------------------------------
function buildListTree(items: ListItem[]): ListItem[] {
  const roots: ListItem[] = []
  const stack: ListItem[] = []

  for (const item of items) {
    while (stack.length && stack[stack.length - 1].level >= item.level) stack.pop()
    if (stack.length) {
      stack[stack.length - 1].children.push(item)
    } else {
      roots.push(item)
    }
    stack.push(item)
  }
  return roots
}

// ---------------------------------------------------------------------------
// React rendering
// ---------------------------------------------------------------------------
const HEADING_CLASS: Record<number, string> = {
  1: 'mt-4 mb-2 font-display text-lg font-bold uppercase tracking-tight text-secondary',
  2: 'mt-4 mb-2 font-display text-base font-bold uppercase tracking-tight text-secondary',
  3: 'mt-4 mb-1.5 font-display text-sm font-bold uppercase tracking-tight text-secondary',
  4: 'mt-3 mb-1 text-xs font-bold uppercase tracking-wide text-secondary',
}

function renderList(items: ListItem[], ordered: boolean, keyPrefix: string): React.ReactNode {
  const tree = buildListTree(items)
  const Tag = ordered ? 'ol' : 'ul'
  return (
    <Tag
      className={`${ordered ? 'list-decimal' : 'list-disc'} space-y-1 pl-5 marker:text-primary marker:font-bold`}
    >
      {tree.map((item, idx) => (
        <li key={`${keyPrefix}-li-${idx}`} className="pl-0.5">
          <span>{renderInline(item.text, `${keyPrefix}-li-${idx}`)}</span>
          {item.children.length > 0 &&
            renderList(item.children, item.children[0].ordered, `${keyPrefix}-li-${idx}-sub`)}
        </li>
      ))}
    </Tag>
  )
}

function renderBlock(block: Block, idx: number): React.ReactNode {
  const key = `blk-${idx}`
  switch (block.type) {
    case 'heading': {
      const level = Math.min(Math.max(block.level, 1), 4)
      const Tag = (`h${level}` as unknown) as keyof React.JSX.IntrinsicElements
      return (
        <Tag key={key} className={HEADING_CLASS[level]}>
          {renderInline(block.text, key)}
        </Tag>
      )
    }
    case 'hr':
      return <hr key={key} className="my-3 border-0 border-t border-[#e5e5e5]" />
    case 'code':
      return (
        <div key={key} className="my-3">
          {block.lang && (
            <div className="border border-b-0 border-[#e5e5e5] bg-[#faf9f5] px-2 py-1 font-mono text-[10px] uppercase tracking-wider text-tertiary">
              {block.lang}
            </div>
          )}
          <pre className="overflow-x-auto border border-[#e5e5e5] bg-secondary p-3 font-mono text-[11px] leading-relaxed text-white">
            <code>{block.code}</code>
          </pre>
        </div>
      )
    case 'table':
      return (
        <div key={key} className="my-3 overflow-x-auto">
          <table className="w-full border-collapse text-left text-[11px]">
            <thead>
              <tr>
                {block.header.map((cell, c) => (
                  <th
                    key={`${key}-h-${c}`}
                    className="border border-[#e5e5e5] bg-[#faf9f5] px-2 py-1.5 font-mono font-bold uppercase tracking-wide text-secondary break-words"
                    style={block.align[c] ? { textAlign: block.align[c] as 'left' } : undefined}
                  >
                    {renderInline(cell, `${key}-h-${c}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {block.rows.map((row, r) => (
                <tr key={`${key}-r-${r}`}>
                  {row.map((cell, c) => (
                    <td
                      key={`${key}-r-${r}-${c}`}
                      className="border border-[#e5e5e5] px-2 py-1.5 align-top break-words"
                      style={block.align[c] ? { textAlign: block.align[c] as 'left' } : undefined}
                    >
                      {renderInline(cell, `${key}-r-${r}-${c}`)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )
    case 'list':
      return (
        <div key={key} className="my-2">
          {renderList(block.items, block.ordered, key)}
        </div>
      )
    case 'quote':
      return (
        <blockquote
          key={key}
          className="my-2 border-l-2 border-primary bg-[#faf9f5] px-3 py-2 italic text-secondary"
        >
          {block.text.split('\n').map((l, li) => (
            <div key={`${key}-q-${li}`}>{renderInline(l, `${key}-q-${li}`)}</div>
          ))}
        </blockquote>
      )
    case 'paragraph':
    default:
      return (
        <p key={key} className="my-2 first:mt-0 last:mb-0">
          {renderInline((block as { text: string }).text, key)}
        </p>
      )
  }
}

export interface MarkdownMessageProps {
  text: string
  className?: string
}

export const MarkdownMessage: React.FC<MarkdownMessageProps> = ({ text, className = '' }) => {
  const blocks = React.useMemo(() => parseBlocks(text || ''), [text])
  return (
    <div className={`text-[13px] leading-relaxed text-secondary ${className}`}>
      {blocks.map((b, i) => renderBlock(b, i))}
    </div>
  )
}

export default MarkdownMessage
