/**
 * The example, as the Conformance Suite of Ibercivis/citsci-federation reads
 * it. The suite's runner loads this file inside its own container, where
 * `#conformance-suite` resolves. Nothing outside that container resolves it.
 */

import { type BrokeredApp, absent, configured, navigating } from "#conformance-suite";

const EXAMPLE: BrokeredApp = {
  name: "The example",
  // The address that the workflow gives the Action as `candidate-base-url`.
  base: configured("CONFORMANCE_CANDIDATE_BASE_URL"),

  signInPath: "/sign-in",
  ibercivisOffer: (page) => page.getByRole("link", { name: "Sign in with Ibercivis" }),
  profilePath: "/account",

  existingAccounts: absent("The example has no accounts of its own: Ibercivis is its only way in"),
  closedState: absent(
    "The example has no way in of its own to close: no password form, no registration, no other provider",
  ),
  anonymousUse: {
    async use(page) {
      await page.goto(`${EXAMPLE.base}/`);
      await page.getByText("Anyone can read this page without an account.").waitFor();
    },
  },
  mobile: absent("The example has no mobile app"),

  async arrive(page) {
    await page.waitForURL((url) => url.pathname === "/account");
  },

  async personIdentifier(page) {
    await page.goto(`${EXAMPLE.base}/account`);
    return (await page.locator("#account-id").innerText()).trim();
  },

  async pressSignOut(page) {
    await page.goto(`${EXAMPLE.base}/account`);
    await navigating(page, () => page.getByRole("button", { name: "Sign out" }).click());
  },
};

export default EXAMPLE;
