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

**To Reproduce**
A minimal Go snippet that reproduces the issue (key, IV/nonce, input and the calls made):

```go
// ...
```

**Expected behavior**
What you expected to happen (e.g. expected ciphertext/plaintext, tag or error).

**Actual behavior**
What happened instead (output, returned error or panic message).

**Environment (please complete the following information):**
 - Module version / commit: [e.g. v0.1.0 or a commit hash]
 - Go version: [output of `go version`]
 - OS/Arch: [e.g. linux/amd64, windows/arm64]

**Additional context**
Add any other context about the problem here.
