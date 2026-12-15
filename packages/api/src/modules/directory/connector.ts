import type { DirectoryDiagnosis, DirectoryGroup, DirectoryPerson } from "@sbom/shared";

/**
 * One kind of directory, as the rest of the platform sees it.
 *
 * Everything above this interface - linking squads to groups, the sync, sign-in membership -
 * asks these few questions and never learns which directory answered. A new kind of directory
 * (Entra ID through Microsoft Graph, say) is one more implementation of this, nothing else.
 *
 * Read only. No method changes anything in the directory.
 */
export interface DirectoryConnector {
  /** Connects, signs in, finds the base and runs one sample search. Never throws. */
  test(): Promise<DirectoryDiagnosis>;
  /** Signs in and reads the domain's base DN from the server's root entry. Optional for test doubles. */
  detectBaseDn?(): Promise<{ baseDn: string | null; server: string }>;
  /** Groups whose name contains `query`, at most `limit`. */
  findGroups(query: string, limit?: number): Promise<DirectoryGroup[]>;
  /**
   * Every group under `searchBase` (the connection's base DN when null), or only those whose
   * name starts with `nameStartsWith`, whatever its case. Unsorted, unlimited.
   */
  listGroups(options: { searchBase?: string | null; nameStartsWith?: string | null }): Promise<DirectoryGroup[]>;
  /** One group by its permanent id, or null when it no longer exists. */
  group(id: string): Promise<DirectoryGroup | null>;
  /** Everyone in the group, including through groups nested inside it. */
  members(groupId: string): Promise<DirectoryPerson[]>;
  /** A person by email address (the attribute the connection names), or null. */
  personByEmail(email: string): Promise<DirectoryPerson | null>;
  /** Ids of every group the person is in, directly or through nested groups. */
  groupsOf(personId: string): Promise<string[]>;
  /** Every group the person is in, directly or through nested groups. */
  memberOf(personId: string): Promise<DirectoryGroup[]>;
  /** One person by their permanent id, or null. */
  person(id: string): Promise<DirectoryPerson | null>;
  /** People whose name, email or sign-in name contains `query`, at most `limit`. */
  findPeople(query: string, limit?: number): Promise<DirectoryPerson[]>;
  /**
   * The person a login form's user name means: their sign-in name (with or without DOMAIN\),
   * user principal name, or email. Null when nobody, or more than one, matches.
   */
  personForSignIn(userName: string): Promise<(DirectoryPerson & { dn: string }) | null>;
  /** Checks a person's password by signing in to AD as them. Never stores or logs it. */
  checkPassword(dn: string, password: string): Promise<PasswordCheck>;
}

/** What AD said about a password. */
export type PasswordCheck = "ok" | "wrong" | "locked" | "expired" | "disabled";

/** Raised for a failure the screen can explain; `code` says which step failed. */
export class DirectoryError extends Error {
  constructor(
    readonly code: DirectoryDiagnosis["code"],
    message: string,
    readonly detail: string | null = null,
  ) {
    super(message);
  }
}
