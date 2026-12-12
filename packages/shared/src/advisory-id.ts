/**
 * The id to show for an advisory: its CVE when it has one, whether that is the advisory's own
 * id or one of its aliases, so the same vulnerability reads the same everywhere. The rest
 * (GHSA, distro ids, other CVEs) come after it.
 *
 * For display only: links, accepted risks and exports meant for other tools keep the
 * advisory's own id, which is what the platform stores.
 */
export function preferCve(id: string, aliases: readonly string[] = []): { primary: string; others: string[] } {
  const all = [id, ...aliases.filter((a) => a !== id)];
  const cve = all.find((x) => /^CVE-/i.test(x));
  const primary = cve ?? id;
  return { primary, others: all.filter((x) => x !== primary) };
}

/** Just the id to show, for sentences, titles and report cells. */
export function shownId(a: { vulnerabilityId: string; aliases?: readonly string[] }): string {
  return preferCve(a.vulnerabilityId, a.aliases).primary;
}

/** The ids that are not shown first, for an export's Aliases column. */
export function otherIds(a: { vulnerabilityId: string; aliases?: readonly string[] }): string[] {
  return preferCve(a.vulnerabilityId, a.aliases).others;
}
