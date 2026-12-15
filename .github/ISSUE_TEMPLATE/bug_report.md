---
name: Bug report
about: Create a report to help us improve
title: "[BUG]"
labels: bug
assignees: ''
type: Bug

---

**Describe the bug**
A clear and concise description of what the bug is.

**Affected package**
e.g. `pkg/block/aes`, `pkg/block/des`, `pkg/mode`, `pkg/aead/gcm`, `pkg/padding`

> [!WARNING]
> Issues are public. **Never paste real keys, IVs/nonces, plaintext or ciphertext from production or personal data.**
> Use only disposable test keys (e.g. random or all-zero bytes, or published test vectors) and non-sensitive input.
> If the bug only shows up with sensitive data, find a synthetic input that triggers it first.

**To Reproduce**
A minimal Go snippet that reproduces the issue (calls made, plus a **synthetic** key, IV/nonce and input):

```go
// ...
```

**Expected behavior**
What you expected to happen (e.g. expected ciphertext/plaintext, tag or error), for the synthetic input above only.

**Actual behavior**
What happened instead (output, returned error or panic message), for the synthetic input above only. Redact any values that are not synthetic.

**Environment (please complete the following information):**
 - Module version / commit: [e.g. v0.1.0 or a commit hash]
 - Go version: [output of `go version`]
 - OS/Arch: [e.g. linux/amd64, windows/arm64]

**Additional context**
Add any other context about the problem here.
