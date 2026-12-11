# Acceptance scaffolds

Guarded, opt-in fork tests against real protocols. They are excluded
from default test discovery and only run when explicitly targeted with
`SUIFORGE_E2E=1` set, a running fork, and the seeds the scaffold names.

Without the env guard a scaffold throws SKIP — a skip is never a pass.
