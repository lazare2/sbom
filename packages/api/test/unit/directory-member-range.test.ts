import { describe, expect, it } from "vitest";
import { memberRange } from "../../src/modules/directory/ldap-connector.js";

describe("a group's member list read in ranges", () => {
  const entry = (attrs: Record<string, unknown>) => ({ dn: "CN=Squad,DC=corp,DC=example", ...attrs }) as never;

  it("a middle range says where it stopped, so the next one starts after it", () => {
    expect(memberRange(entry({ "member;range=0-1499": ["CN=a", "CN=b"] }))).toEqual({ values: ["CN=a", "CN=b"], last: 1499 });
  });

  it("the last range ends in a star", () => {
    expect(memberRange(entry({ "member;range=1500-*": ["CN=c"] }))).toEqual({ values: ["CN=c"], last: null });
  });

  it("a server that does not hand out ranges sends the whole list at once", () => {
    expect(memberRange(entry({ member: "CN=only" }))).toEqual({ values: ["CN=only"], last: null });
  });

  it("an empty group has no member list", () => {
    expect(memberRange(entry({}))).toBeNull();
    expect(memberRange(undefined)).toBeNull();
  });

  it("does not take another attribute for the member list", () => {
    expect(memberRange(entry({ memberOf: ["CN=x"] }))).toBeNull();
  });
});
