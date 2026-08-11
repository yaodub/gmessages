/**
 * The one base every error this library throws extends.
 *
 * Two things a consumer wants that a bag of unrelated `Error` subclasses cannot give: a single
 * `instanceof` that answers "did this come from gmessages?", and a discriminant that survives the
 * hazard `instanceof` does not — a dependency tree with two copies of this package, where an error
 * built by one copy fails `instanceof` against the other's class. `code` is a plain string, equal to
 * the subclass name, and comparing it holds across that boundary.
 */
export class GmessagesError extends Error {
  /**
   * Stable discriminant, equal to the subclass's `name`. Prefer this to `instanceof` when the check
   * has to hold across package-duplication or a structured-clone boundary, where class identity does
   * not survive but a string does.
   */
  get code(): string {
    return this.name;
  }
}
