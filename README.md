# Reader batch 38

20 evidence folders, `01` to `20`, each made by `tools/verify_card.py --prepare` for one card. `verify_card.md` is the reader's instruction.

**For the reader.** Follow `verify_card.md` in each folder: `brief.md` first, then `rules.md`, `source/`, `code/`, `traces/` and `card.md` for what the brief doesn't settle. There is no `run` tool. Give one verdict per folder: accept, or reject with one class and the reason.

**What the folders leave out.**
- Each card's `reviews` list, in all of them.
- The call trees of cited transactions. Our node has no trace call, so `brief.md` and `traces/` show "not traced". That says nothing about whether the transaction succeeded: a card's `tx` checks were run, and their result is in the brief.
