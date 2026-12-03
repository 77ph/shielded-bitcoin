# Audits

The audits of this repository: each report with the commit it covers, its
findings, and the issue and the fix of each finding.

**None of these is an external, third-party audit.** They are internal
audits: one of the project's authors, acting as an auditor rather than as a
developer, with an AI model from another vendor than the one that
writes the code. The
project runs on test networks and holds no real funds (the
[status note](../README.md) and [`docs/BOUNDARY.md`](../docs/BOUNDARY.md)).

## Internal audits

| Audit | Covers | Findings | State |
|---|---|---|---|
| [`audit1`](audit1/README.md), 2026-12-02 | `472edd72784f44abca07780a661b35e738bc7d8c`: both families, the recursive replay proof of variant A, the chain sources, the services | 2 High, 6 Medium, about 15 Low, about 9 notes, one carried obligation (the peg's backing) | every finding fixed and its issue closed (#1 to #10); the obligation built as code in #9 |

Earlier internal reviews, kept where they were written: the
[`docs/REVIEW-*.md`](../docs/) files, the security reviewer's firsthand
reviews of each design and implementation.

## External audits

None.

## How a report is kept

- A report names the commit it read. A finding names the file and what an
  attacker or a mistake can do with it; a person is never named.
- Each finding gets an issue. The commit that fixes it references the
  issue, and the report's table names that commit.
- Exploit code written during an audit is not published here; the fix's
  regression test is in the repository.
- Dates are UTC.
