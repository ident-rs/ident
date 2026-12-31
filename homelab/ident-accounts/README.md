# ident-accounts

Accounts, sessions, enrolment, the two login methods, recovery, administration and the audit log of an ident deployment, as steps over a store that the host supplies. It does no I/O of its own, and builds for the host target and for wasm32.

A host builds one `Core` from its `Config` and calls an operation, which returns a `Step`. The host does what the step asks (load rows, apply an effect in one transaction, fetch a breach range, have a password hashed in another isolate) and resumes it, until `Done`. Then it does the followups of the outcome, such as a mail, and counts its signals.
