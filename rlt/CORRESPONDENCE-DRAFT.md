# A06 correspondence matrix — draft, review pending

Source: frozen upstream proofs/README.md. Names below are representative public claims, not a complete declaration-level mapping. The reviewer must add exact full declaration sets, source and caller locations, concrete test group evidence and a disposition; compilation alone does not close this gate.

| Group | Representative target | Pure implementation | Runtime / scope boundary | Expected related evidence |
|---|---|---|---|---|
| 1 | prepareCompaction_firstKept | prepareCompaction, projectEntries, contextEntries | Valid ID and transcript-shape conditions; summary not verbatim | compaction |
| 2 | transformMessages_exactly_one_result | transformMessages | Per ID, per turn; synthetic result != observation | tool result pairing |
| 3 | branch_spec | SessionState.branch | Bounded walk; cycles and IO branch creation not fully proved | sessions |
| 4 | Message.ofJson_system, currentSystemMessage_reload | JSON encoding/parser; currentSystemMessage | JSON-value round trip, not text/file fidelity; assistant messages excluded; distinct section names | system section order |
| 5 | truncateHead_spec, truncateTail_spec | truncateHead, truncateTail, tailWithinBytes | Newline semantics and byte limit; actual tool IO separate | tail truncation, read, bash |
| 6 | clampMaxTokens_fits | clampMaxTokens | Relative to estimated tokens, 4096 margin under stated premise | provider tests |
| 7 | mergeHeaders_nodup, mergeHeaders_last_wins | mergeHeaders | ASCII header names; transport request separate | provider tests |
| 8 | validateToolArguments_argumentsError, shouldTerminateToolBatch_iff | parseToolArguments, validateToolArguments, shouldTerminateToolBatch | IO dispatch and partial schema checker not proved | validation, tool errors |
| 9 | normalizeToolCallId_length, normalizeToolCallId_chars | normalizeToolCallId | Length and character constraints, not injectivity | Bedrock request |
| 10 | selectSessions_cwd, selectSessions_complete | selectSessions | Directory spelling and actual listSessions IO | sessions of colliding directories |
| 11 | bearerEndpoint_regional | arnRegion, bearerEndpoint | Pure endpoint selection under assumptions; explicitly selected endpoints and actual transport separate | Bedrock auth, catalog overlay |
| 12 | currentSystemSnapshot_context | currentSystemSnapshot, currentSections, currentTools | No subsequent system messages premise; IO append/reload and update wiring not proved | system prompt after compaction |

All entries are **PENDING**. This document makes no claim that the observed executable conforms to any row.
