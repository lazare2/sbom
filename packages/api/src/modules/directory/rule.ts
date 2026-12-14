/**
 * The squad-group rule: which directory groups are squads, by a regular expression on the name.
 *
 * Directories cannot search by regular expression, so the platform reads the groups and tests
 * each name itself. When the pattern starts with fixed letters (^adm), only groups whose name
 * starts with them are read: AD answers that from its index, which matters in a directory with
 * tens of thousands of groups. The letters only narrow what is read; the pattern still decides.
 */

/** Characters that may follow a backslash and then stand for themselves. */
const ESCAPED_LITERAL = /[.\-_\\ ()[\]{}*+?^$|/#&~=!<>:,'"@%]/;
const PLAIN = /[A-Za-z0-9 _\-]/;

/**
 * The fixed text every match must start with, or null. Conservative: anything it is unsure of
 * (alternation, classes, groups) ends the prefix, and a letter made optional is dropped.
 */
export function literalPrefix(pattern: string): string | null {
  if (!pattern.startsWith("^")) return null;
  // An alternation anywhere could let a match start differently: ^adm|ops.
  if (/(^|[^\\])\|/.test(pattern)) return null;
  let out = "";
  for (let i = 1; i < pattern.length; i++) {
    const c = pattern[i]!;
    if (c === "\\") {
      const next = pattern[i + 1];
      if (next !== undefined && ESCAPED_LITERAL.test(next)) {
        out += next;
        i++;
        continue;
      }
      break;
    }
    if (PLAIN.test(c)) {
      out += c;
      continue;
    }
    // The last letter may be absent (adm?, adm*, adm{0,1}): it is not part of every match.
    if (c === "?" || c === "*" || c === "{") out = out.slice(0, -1);
    break;
  }
  return out.length > 0 ? out : null;
}

/** The rule as a test on a group name. */
export function compileRule(pattern: string, ignoreCase: boolean): (name: string) => boolean {
  const re = new RegExp(pattern, ignoreCase ? "i" : "");
  return (name) => re.test(name);
}
