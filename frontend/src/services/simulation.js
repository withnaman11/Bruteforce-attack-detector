// SAFE demo scenarios. Each step is an ordinary call to POST /login on the
// local demo app, so it travels through exactly the same pipeline as a real
// user. Fixed, tiny scripts only: no wordlists, no password guessing, and it
// can only target this prototype's backend.
import { api } from "./api";

const WRONG = "wrong-password";
const step = (username, password, ip) => ({ username, password, ip });

export const SCENARIOS = [
  {
    id: "normal",
    label: "Normal activity",
    description: "Different users log in from their own IPs, with one typo. No incident expected.",
    steps: [
      step("alice", "Alice#2026", "10.0.0.11"),
      step("bob", "Bob#2026", "10.0.0.12"),
      step("charlie", "typo-password", "10.0.0.13"),
      step("charlie", "Charlie#2026", "10.0.0.13"),
      step("diana", "Diana#2026", "10.0.0.14"),
    ],
  },
  {
    id: "single-account",
    label: "Brute force on one account",
    description: "6 failed logins against 'alice' from one IP. Triggers Rule 1.",
    steps: Array.from({ length: 6 }, () => step("alice", WRONG, "203.0.113.50")),
  },
  {
    id: "multi-account",
    label: "Multiple accounts from one IP",
    description: "One IP fails against 6 accounts (2 tries each). Triggers Rules 3 and 2.",
    steps: ["alice", "bob", "charlie", "diana", "eve", "frank"].flatMap((user) => [
      step(user, WRONG, "203.0.113.77"),
      step(user, WRONG, "203.0.113.77"),
    ]),
  },
  {
    id: "success-after-fail",
    label: "Success after failures",
    description: "4 failures on 'bob', then the correct password from the same IP. Triggers Rule 4.",
    steps: [
      ...Array.from({ length: 4 }, () => step("bob", WRONG, "198.51.100.23")),
      step("bob", "Bob#2026", "198.51.100.23"),
    ],
  },
];

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export async function runScenario(scenario, onProgress, delayMs = 350) {
  for (let i = 0; i < scenario.steps.length; i++) {
    const { username, password, ip } = scenario.steps[i];
    let outcome;
    try {
      await api.login(username, password, ip);
      outcome = "SUCCESS";
    } catch (err) {
      outcome = err.status === 401 ? "FAILED" : `ERROR: ${err.message}`;
    }
    onProgress({ index: i + 1, total: scenario.steps.length, username, ip, outcome });
    await sleep(delayMs);
  }
}
