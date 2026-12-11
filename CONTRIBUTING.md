# Contributing to Rokur

## Getting Started

Requires [Bun](https://bun.sh) (CI uses Bun 1.4.1; its install script needs
`unzip`) and [just](https://github.com/casey/just).

```bash
# Clone the repository
git clone https://github.com/metadatastician/rokur.git
cd rokur

# Install dependencies
bun install --frozen-lockfile

# Verify setup
just check   # runs the test suite
just test    # Run test suite
```

### Repository Structure
```
rokur/
├── main.js              # HTTP server and routes
├── config.js            # Environment / TOML configuration
├── audit.js             # Audit logging
├── rate_limit.js        # Per-IP rate limiting
├── policy/              # Policy engine and external adapter example
├── test/                # Test suite (bun test)
├── .github/             # GitHub config
│   ├── ISSUE_TEMPLATE/
│   └── workflows/
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md      # This file
├── GOVERNANCE.md
├── LICENSE
├── MAINTAINERS
├── README.md
├── SECURITY.md
├── Containerfile        # Container image build
└── Justfile             # Task runner
```

---

## How to Contribute

### Reporting Bugs

**Before reporting**:
1. Search existing issues
2. Check if it's already fixed in `main`
3. Determine which perimeter the bug affects

**When reporting**:

Use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.yml) and include:

- Clear, descriptive title
- Environment details (OS, versions, toolchain)
- Steps to reproduce
- Expected vs actual behaviour
- Logs, screenshots, or minimal reproduction

### Suggesting Features

**Before suggesting**:
1. Search existing issues and discussions
2. Consider which perimeter the feature belongs to

**When suggesting**:

Use the [feature request template](.github/ISSUE_TEMPLATE/feature_request.yml) and include:

- Problem statement (what pain point does this solve?)
- Proposed solution
- Alternatives considered
- Which perimeter this affects

### Your First Contribution

Look for issues labelled:

- [`good first issue`](https://github.com/metadatastician/rokur/labels/good%20first%20issue) — Simple Perimeter 3 tasks
- [`help wanted`](https://github.com/metadatastician/rokur/labels/help%20wanted) — Community help needed
- [`documentation`](https://github.com/metadatastician/rokur/labels/documentation) — Docs improvements
- [`perimeter-3`](https://github.com/metadatastician/rokur/labels/perimeter-3) — Community sandbox scope

---

## Development Workflow

### Branch Naming
```
docs/short-description       # Documentation (P3)
test/what-added              # Test additions (P3)
feat/short-description       # New features (P2)
fix/issue-number-description # Bug fixes (P2)
refactor/what-changed        # Code improvements (P2)
security/what-fixed          # Security fixes (P1-2)
```

### Commit Messages

We follow [Conventional Commits](https://www.conventionalcommits.org/):
```
<type>(<scope>): <description>

[optional body]

[optional footer]
```

## Signed commits

Every commit that reaches the default branch must be signed; a ruleset refuses
unsigned pushes. Estate policy:
[SIGNING-POLICY](https://github.com/hyperpolymath/standards/blob/main/docs/SIGNING-POLICY.adoc).

- **People and interactive agents** sign with an SSH key registered on GitHub
  as a *signing* key (`gpg.format=ssh`, `user.signingkey=<key>.pub`,
  `commit.gpgsign=true`). The committer email must be verified on that account.
- **Apps, bots and workflows** never `git push` local commits. They write
  through the API (`createCommitOnBranch` or the estate `signed-push` action)
  so that GitHub signs each commit.
- Merge PRs with **squash**. The ruleset checks every commit on the PR branch,
  not just the result, so one unsigned commit blocks the merge. Re-create such a
  branch with signed commits (`git cherry-pick -S`) and open a new PR.
  Rebase-merge replays commits unsigned and is disabled.
