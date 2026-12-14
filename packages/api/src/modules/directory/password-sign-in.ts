import type { DirectoryPerson } from "@sbom/shared";
import type { PasswordCheck } from "./connector.js";
import type { DirectoryService } from "./directory.service.js";

/** The AD person a login form's user name means, with what is needed to check their password. */
export type SignInPerson = DirectoryPerson & { dn: string };

/**
 * Signing in with the AD user name and password (Admin > Directory > Sign In With AD Password).
 *
 * Two steps, so the caller can count failures per AD person between them: whoever typed
 * "alice", "CORP\alice" or "alice@corp.example" is one person with one attempt limit.
 * A directory that cannot be reached answers "unavailable"; nothing here throws.
 */
export class DirectoryPasswordSignInService {
  constructor(
    private readonly deps: {
      directory: Pick<DirectoryService, "passwordSignInWorking" | "connector">;
      logger: { warn(obj: unknown, msg?: string): void };
    },
  ) {}

  working(): Promise<boolean> {
    return this.deps.directory.passwordSignInWorking().catch(() => false);
  }

  async person(userName: string): Promise<SignInPerson | null | "unavailable"> {
    try {
      return await (await this.deps.directory.connector()).personForSignIn(userName);
    } catch (error) {
      this.deps.logger.warn({ err: error }, "AD did not answer a sign-in lookup");
      return "unavailable";
    }
  }

  async check(person: SignInPerson, password: string): Promise<PasswordCheck | "unavailable"> {
    try {
      return await (await this.deps.directory.connector()).checkPassword(person.dn, password);
    } catch (error) {
      this.deps.logger.warn({ err: error }, "AD did not answer a password check");
      return "unavailable";
    }
  }
}
