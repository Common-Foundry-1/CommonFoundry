# Block locks

Block locks are votes from a fixed set of signers that fix a block in place, so that a miner with
more work behind another branch cannot replace it. This document states what the rule relies on,
what a node and a signer do, what is claimed, and what it costs when the assumptions fail.

## 1. Values and where they live

- **Signers and threshold.** Three signers, two needed (`Q` = 2). Each signer makes their own key with
  `cmfd-node lock-signer-new` and gives out only the public key.
- **Window.** `W` = 120 s (`LOCK_WINDOW_SECS`). Signers wait `T_wait` = 30 s by default; the signer
  program accepts 30 to 35 s (`--wait-secs`).
- **Mainnet.** The three keys, the threshold and the start and end heights are fixed in the release, in
  `MAINNET_LOCKS` (`crates/cmfd-node/src/lock_floor.rs`), held to the agreed values by a test. While it
  is `None` a mainnet node has no locks and behaves as before. Another release is required before the
  end height (N8). Each signer can check their own key in it against the first line of
  `lock-signer.record` in their folder.
- **Code** (in `crates/cmfd-node/src/`). Section 3 is `block_lock.rs`. Section 4 is `lock_floor.rs`
  with the peer side in `p2p.rs` and `peer.rs` (`GetLockVotes` and `LockVotes` frames), the status and
  `POST /v1/lock-votes` in `lib.rs`, and the hooks in `late_branch.rs`, `pruning.rs` and
  `startup_snapshot.rs`. Section 5 is `lock_signer.rs` (`lock-signer-new`, `lock-signer-run`). Tests:
  `lock_floor_tests.rs`, `lock_rpc_tests.rs`, `lock_signer_tests.rs`, `p2p_lock_tests.rs` and the tests
  inside `block_lock.rs`.

## 2. What the rule relies on (the model)

- **M1. Signers.** Three named signers. Each runs the signer software unchanged and keeps its key secret.
  A signer may be offline, crash and restart at any moment. A signer does not cheat. Its clock is within
  `W/4` of true time.
- **M2. The miner.** A miner may have most of the hash rate. It may hide blocks, choose when to release
  them and choose which nodes hear a block first.
- **M3. Timing between signers' nodes.** Signers' nodes hold direct connections to each other and to the
  project relays; the miner cannot cut or delay them.
  - `T_net`: a vote handed to its node by an online signer reaches the other online signers' nodes within
    `T_net`.
  - `D_blk`: when one signer's node makes a block its active tip, every other online signer's node knows,
    within `D_blk`, that a peer has that tip (it has the block, or sees a peer showing more work).
  - **Safety condition: `T_wait > D_blk + T_poll + T_send + T_net`.** Measured so far: section 11.
  - **Lock condition: `T_wait + D_blk + T_poll < W/2`.** A signer held by S3 votes that much later than
    the others, and two clocks may differ by `W/2`; beyond this its vote pairs with nobody's.
- **M4. Other nodes.** An ordinary node may get blocks and votes late and in any order, but gets them in
  the end.

Everything outside M1 to M4 is in section 8.

## 3. Votes and locks

- **Vote:** signer key, height `h`, block id, time `t` (the signer's clock in whole seconds when it
  signed), and the signer's signature over: a fixed label, the network id, the **rule id** (a hash of the
  signer list and `Q`), `h`, the block id and `t`.
- **Valid vote:** the signer is one of the three in the release, the signature is good, and
  `start <= h < end`. Two votes are the same vote when signer, `h`, block id and `t` are equal.
- **Lock:** valid votes from `Q` different signers for the same block at the same height, whose times all
  lie at most `W` seconds apart. `Q` = 2, `W` = 120 s. Both are in the release. When more votes than
  needed qualify, the earliest group is the one stored; which group is stored changes nothing.
- **Void lock:** a lock whose block turns out to have another height than `h`, or whose chain conflicts
  with a release checkpoint. A node drops it, remembers that it is void and ignores votes for it.
- A lock on a block covers all of its ancestors.
- **Order of locks:** lock X is better than lock Y when X is at a greater height, or at the same height
  with the smaller block id (the 32 bytes compared from the first byte on). Any two locks are ordered.
- **Counting.** Every valid vote counts. A signer with two different valid votes at one height (another
  block, or the same block with another time) is a proven double-voter; the two votes are the proof. Both
  still count, so every node can form the same locks.

## 4. Node rules

- **N1. Floor and target.** On disk the node keeps:
  - the **floor**: the best lock whose block is on its active chain;
  - the **target**: the best lock it knows, when that is better than the floor and its block is not on
    the active chain;
  - other valid votes at or above the best lock's height: at most 256 per signer (the highest are kept)
    and at most 2 per signer per height (the first two to arrive), whether or not the node has the block;
  - one proof of a double vote per signer (the first seen).
- **N2. Never below the floor.** A branch that leaves the active chain below the floor block never becomes
  active through fork choice, whatever its work. A block on such a branch is refused before its proof or
  work is checked, unless it may be the target's block or an ancestor of it. The node cannot tell an
  ancestor of a target it does not hold from any other block below the target, so while there is a
  target every block whose parent is below the target's height is let through this check. Such a block
  is stored after the usual checks. When its branch leaves the chain below the floor it becomes active
  only as part of the target's chain (N3), never by its work; when it leaves the chain above the floor,
  N4 decides as for any block. The refusal is never remembered as "invalid block": the same block may
  be needed later for a target. A window of blocks from a peer in which a block is refused at sight has
  none of its proofs or work checked. (While there is a target, a block whose parent comes in the same
  window is judged only when its turn comes, after the window's checks.)
- **N3. Reaching a target.** While there is a target:
  - block stored: the node switches to the stored chain that contains it, even with less work, even if it
    leaves the old floor. Among stored chains that contain it, today's rules pick the tip. The target then
    becomes the floor;
  - block not stored: the node syncs from every peer, whatever that peer's work, until the block and its
    missing ancestors have arrived, then does the above. It cannot ask for a block by id, so it takes
    what its peers' chains hold. Those blocks are exempt from N2 (as N2 says) and from the side-branch
    depth limit;
  - until the switch is done the old floor stays the floor;
  - a switch that fails, whatever the reason (storage, a proof worker that is missing or fails), is
    logged and tried again at the next block or vote. The votes stay kept and the node keeps running.
- **N4. Above the floor** today's rules decide (most work, with the late-branch rule).
- **N5. Waiting.** While there is a target the node serves no mining template and reports that it is
  waiting and why. There is no time limit. A target that needs a block below the node's pruned base cannot
  be reached and the node needs a resync. This version does not detect that by itself: the node keeps
  waiting and its status keeps showing the target.
- **N6. Passing on.** At every exchange with a peer on the lock release, a node sends the `Q` votes of the
  best lock it knows (the target while there is one, else the floor) when that lock is better than the
  peer's best, and the other votes it holds at or above the peer's best lock. A set of `Q` votes that
  makes a lock better than the node's best is always accepted together, also when buffers are full. Both
  kinds of session a node opens (the one that fetches blocks and the one that offers its own) trade votes
  first. **A node that newly keeps a vote opens a session to each of its configured peers at once**,
  without waiting for its next round; other peers get the vote at their next exchange. That push is a
  best effort: it is skipped at a moment the node is busy and for a peer that keeps answering "busy", and
  it is tried at most 3 times. The node's round (every 2 s, one configured peer after another) is what
  bounds it. Signers' nodes are configured peers of each other (S7), so `T_net` is normally one session
  set-up and at worst one round.
  A vote's signature is checked only when the vote could change something: it could make a better lock
  than the best one or would be the first proof of its signer's double vote; it is not for a void lock,
  not already held and not a copy of one earlier in the same batch; and its signer has room for it, or
  enough signers have voted for its block to lock it (then one forged vote ends the work on that
  block). After 8 bad signatures the rest of a batch is refused unchecked. So a batch costs a node at
  most 8 bad checks and a few real ones beyond the votes it can use.
- **N7. Restart.** Floor, target, votes and proofs are read from disk. If the chain the node starts on
  does not contain the floor's block, the node follows its best lock as in N3 before it does anything
  else: where its stored blocks allow, it moves to the chain that holds its best lock's block (until
  then it has no floor). A target is resumed. If the floor's block is missing
  from storage, that lock becomes the target. Until it is reached the node has no floor, so N2 refuses
  nothing; pruning is stopped (N10) and no mining template is served (N5). The node opens also when its
  best lock cannot be followed at that moment; it logs why and tries again at the next block or vote.
- **N8. Expiry.** No vote with `h >= end` is valid. The last lock stays as the floor. **Before `end` a
  release must ship that either raises `end`, or names a height below `end` above which it counts no votes
  and, once the chain is past that height, pins a block there as a release checkpoint.** Raising `end`
  only moves the opening in O2; the second form closes it. Nodes left on the lock release stay open to O2.
  The release that does the second form must keep a node's stored floor when that floor is above the new
  height (as this build stands, a lower `end` alone would make a node drop such a floor on restart, and a
  pruning node would then stop pruning at the block below `start`). Raising `end` needs no such care:
  stored votes and locks carry over, because the rules id covers the signers and the threshold only.
- **N9. Proof of a double vote** is stored, shown in status and logged. It changes nothing by itself.
- **N10. Pruning** never passes the block below the floor. While there is a target, pruning stops. From
  `start` on, a node that has no lock yet does not prune past the block below `start`. So a late lock
  can still be reached, at the cost of disk space for as long as no new lock forms.

Old-version nodes ignore votes. They follow most work and may sit on another chain whenever a lock
overrules work. Every pool, exchange and service must run the lock release before `start`.

## 5. Signer rules

A signer is a small program beside its own node. It reads the node's state every `T_poll` and hands votes
to it.

- **S0. Terms.**
  - A signer's node **hears** another signer's node whenever it opens a session to it, at the address
    its operator gave: the other node states the work of its active tip at the start. The node keeps,
    per other signer's node, the last work it stated and when. A session opened *to* the node does not
    count: it shows only the address it came from, which other nodes may share.
  - The node is **level** when all hold: it heard at least one other signer's node in the last 30 s; no
    other signer's node, when last heard (however long ago), stated more work than the node's own tip
    has now; it holds no lock better than the one it stands on (it has no target); it is checking no
    block. Relays and other peers do not count for "more work", so the miner cannot silence signers
    through a relay. A peer's lock counts only once the node holds its votes. Work that a signer's node
    stated for a tip on a branch this node refuses below its locked block is left out: with that tip
    the node is neither heard nor ahead. (That branch cannot become this node's chain; a better lock on
    it would show as a target.) The node knows a tip is on such a branch when it refused a block of
    that branch in a session in which the other node stated that same tip. Work stated for any other
    tip counts at once, so after each new block on the refused branch that node counts as heard, and
    as ahead if it states more work, until the node's next round has refused that branch again.
  - A tip is **live** when the signer, already running, saw the node level at the previous tip at some
    poll, every poll since then could read the node, showed no target and showed another signer's node
    heard in the last 30 s, and the tip then changed to a block whose parent is that previous tip. A
    poll in between that shows "checking a block" or "a signer's node states more work" does not undo
    this: that is what the arrival of the next block looks like. A poll that shows no signer's node
    heard does: the others may not have seen a block that arrives then. The vote itself still needs the
    node level at the moment of voting (S1). A tip the node
    reached by a lock switch (N3), or by more than one block at once, or that was already there when the
    signer started, is never live.
- **S1. What it votes for.** Only the node's active tip, at a moment when all hold: the node is level; the
  tip is live; `start <= h < end`; `h` is above every height this signer has ever voted at; S3 allows it.
  It checks again at every poll, so a vote held back by S3 or by a peer being ahead is cast as soon as all
  hold for the tip of that moment.
- **S2. Record first.** It writes the vote to disk (and waits for the disk) before handing it to the node.
  One vote per height, ever. Only one signer program may run on a record: it holds a lock on its folder
  and a second one refuses to start. It also never votes at or below the highest vote by its own key
  that its node holds, whatever its record says. **The key and the record are never copied to a second
  folder or machine**: two copies can each vote at one height before either sees the other's vote.
- **S3. Wait before voting against its own last vote.** Let V be its last vote. If the tip does not
  descend from V's block and the node's floor is below V's height, the signer votes only after the tip
  has, without a break, not descended from V's block for `T_wait`.
- **S4. No stale votes.** A vote the node did not take within `T_send` of its time `t` is never handed
  over again, also not after a restart. It stays in the record (S2 still forbids that height). The node
  keeps and passes on the votes it holds; the signer never re-sends. The node's local route refuses a
  vote whose time is more than `T_send` from its own clock, either way, so a hand-over that was held up
  cannot land late. Both times are whole seconds, so a vote can be almost 6 s old when it lands; the
  numbers below count 6 s. (Votes from peers have no such age limit; `W` governs those.)
- **S5. Restart.** The signer reads its record, sends nothing, and needs a new live tip (S0).
- **S6. Lost record.** The operator must start the signer with an explicit flag. It stays silent until the
  node has been level and the chain has then grown 10 blocks past both the height where it first was
  level and the highest vote by its own key that its node holds (peers pass on the votes they hold, N6,
  so no extra message is needed). That height becomes its record.
- **S7. Connections.** The signer's node has the other signers' nodes as configured peers (it dials
  them, at the same address the signer program is given) and the project relays. Only sessions the
  node opens count (S0), so the rule does not depend on who may connect to it; a firewall is ordinary
  care. The configured peers are few and reachable: the node visits them one after another, and when
  it opens no session to another signer's node for more than 30 s (a slow round, or a long catch-up
  after being behind) the signer counts as cut off. The key and the record stay on one machine (S2).
  The program does not check S7; the operator does. For locks to keep forming when one signer is
  offline, each signer's node must accept sessions from the other two. A node that can only dial out
  is heard by neither of the others, so when one of those two is offline the remaining one hears
  nobody and stops voting (seen in a test between real machines). That costs locking, not safety.

Numbers: `T_poll` = 1 s, `T_send` = 5 s (almost 6 s as built, S4), `T_wait` = 30 s, so `D_blk + T_net`
must stay under 23 s (safety) and `D_blk` under 29 s (lock condition). The signer program takes a
`T_wait` from 30 s to `W/2 - 25 s` = 35 s and refuses any other. "Heard in the last 30 s" (S0) is a
separate number: it only decides whether the signer counts as cut off. If measurement shows
`D_blk + T_net` near 23 s, the fix is a release with a larger `W`. As built, a signer's node learns
that another signer's node is ahead from its own next session to it (its round, every few seconds, or
the sessions it opens at a new tip or vote of its own) or from the blocks themselves arriving;
`D_blk` is to be measured that way.

## 6. Ending

- **Expiry** is N8, with the required release before `end`. There is no other ending: no rule ends
  locks when the network grows, because nodes can disagree about a measured size, and a pause by the
  signers leaves the same opening as `end` does (O2). The release before `end` is where the choice to
  extend or stop is made.

## 7. Claims (inside M1 to M4, Q = 2)

- **C1.** No two locks ever conflict.
- **C2.** A block that any node has seen locked is never replaced.
- **C3.** Every node on the lock release that can reach the best lock's block ends on that lock's chain.
  A node that got the votes so late that the fork lies below its pruned base cannot; it waits, serves no
  mining work and needs a resync (N5). N10 keeps the pruned base below the last lock, so that needs
  either a lock on a branch that leaves the chain below an earlier lock (C1 rules that out inside the
  model), or a node with no lock yet whose chain parted from the locked one below `start`, deeper than
  it keeps blocks.
- **C4. A stall.** While locks do not form, nodes follow today's rules above the last lock. A lock forms
  only from two votes signed within `W` of each other, each for a block that was its signer's live tip.
  A node that gets the votes late undoes whatever it accepted in the meantime that is not on the locked
  chain; payments in those blocks go back to the waiting list.
- **C5.** If two online signers have the same live tip at a height and neither is held by S3, it is locked
  within `T_poll + T_send + T_net`.
- **C6.** After a split height or a stall, locks resume at the first height where two online signers have
  the same live tip and S3 allows both; that is at most about one block later.
- **C7.** A signer that crashes at any point and restarts with its record never signs two votes at one
  height and never completes a lock on a block that is no longer a live tip.

## 8. Outside the model (what it costs when M1 or M3 fails), Q = 2

- **O1. One signer cheats or its key is stolen, the other two online and agreeing.** Locks form without
  it. It can add a second lock at a height where the two honest signers voted for different blocks; nodes
  pick the same one by the order in section 3, so the damage is a flip of about one block, and a double
  vote leaves proof. If the miner keeps the two honest signers split, the cheat decides every lock.
- **O2. One signer cheats and, at some height, the two honest signers split or only one votes, and no
  higher lock follows.** The cheat signs the honest signer's block (with a matching time) and keeps the
  vote. Released later, it pulls every node back to that block, any number of blocks, with no proof left.
  A higher lock ends the threat. So it is open during any stall, **and for good at the last height before
  `end`** until the release in N8 ships. This is worse than a plain stall.
- **O3. Two keys together** can lock any valid chain of their choice: they can replace history back to
  the release checkpoint, repeat that, or name a block nodes cannot reach and so stop mining templates.
  This lasts until a release. They cannot create coins or get an invalid block accepted, but replaced
  history can reverse payments.
- **O4. Timing worse than M3** (`D_blk + T_net` above the margin, or signers' links disrupted): a lock some
  nodes saw can be replaced by a higher lock on another branch. C1 and C2 are then false; the depth is
  not bounded by the rule. Nodes still end on one chain (C3).
- **O5. Two signers cut off from the network together** and fed blocks by the miner can lock the miner's
  chain.
- **O6. Record and node data both lost.** S6 can still let an honest signer vote twice at one height if a
  lock pulled the chain back more than 10 blocks below a vote it had cast. That leaves false proof against
  it and can make two locks at one height (nodes then pick by the order).
- **O7. Removing a signer** needs a release. Nodes on different releases count different signer sets; the
  rule id keeps their votes apart.
- **O8. A signer's clock off by more than `W`.** Its votes pair with nobody's: it counts as offline. With
  another signer really offline, no locks form.
- **O9. A majority miner that stays on old software** keeps building a chain the lock release may refuse.
  The locked chain then has only the other miners' hash rate until difficulty adjusts.

## 9. Why two of three: what Q = 3 would change

- One signer offline, or one split height, means no lock; the miner can prevent a lock at a height by
  getting its block to one signer first.
- Two locks at one height would need all three to double-vote; rewriting history needs all three keys.
- One cheating signer, with the other two honest and online, can stop all locks and, by holding its vote
  back, pull every node back to any block the other two both voted for since the last lock. So with Q = 3
  a single cheat can do alone what needs a cheat plus a split with Q = 2.
- A thief with one key (owner online) can do the same holding-back at any height where the owner's vote
  differed from the other two.
- The opening at `end` (O2) exists for both.

## 10. Cases worth tracing

For each: the worst outcome for an honest node (what it saw replaced, how deep, for how long).

- **A.** Two or three signers vote for honest block A at height h. Before those votes reach each other the
  miner releases a hidden branch B, B', ... that leaves the chain at h-1 and has more work. Include one
  signer's node checking A up to `D_blk` later than the others, and a signer held by S3 from height h-1.
- **B.** A vote arrives late at ordinary nodes (M4), in any order relative to blocks.
- **C.** Signers split: one votes A, one votes A', the third is offline; then it returns.
- **D.** The miner races every height so signers see different blocks first.
- **E.** A signer crashes: before writing, between writing and sending, after sending to one peer; with its
  record and without it; with and without its node's data.
- **F.** A long stall (two signers offline for hours) during which the miner replaces blocks at will, then
  the signers return, one of them with only a stale relay as peer, or syncing an abandoned branch first.
- **G.** A node that is catching up is given votes in any order, or only some, by a dishonest peer; a node
  that synced a heavier chain from an old-version peer then meets a lock on a lighter chain.
- **H.** The start height and the end height: first lock, last lock, votes around `end`.
- **I.** A node restarts in the middle of a switch, or while it has a target; a pruned node meets a lock on
  a side branch.
- **J.** Votes with times at the edge of `W`; a signer whose clock is wrong; the same block voted twice by
  one signer with two times.

## 11. Measured so far

- **Between real machines** (a test network on two servers far apart and one home PC, three nodes and
  three signers, two runs): every block locked with all three signers on and with any one signer
  program stopped. With one whole machine off, locks kept forming only if the other two nodes could
  dial each other: the home PC could not be dialed, so with a server off nothing locked until it came
  back. (One machine off with every node dialable was run on one PC only, where locks kept forming.)
  A branch of ten blocks with more work moved no node.
- **Timing in those runs.** Block travel between nodes was usually under 1 s and vote travel at most
  3.4 s, except once: on the link from the home PC to one server one block took 12.9 s, and the home
  vote for it 12.1 s, both arriving at the same moment (one stall of that link; cause not
  established). Added as the safety condition adds them, `D_blk + T_net` came to 25 s against the
  23 s allowed, so that run's timing check failed. Without that stall the longest was 4.3 s.
- **On mainnet, read only** (the two project relays, far apart, 30 blocks, full size): the gap between
  the two nodes taking the same block as their tip was median 2.2 s, longest 4.7 s (each within
  0.5 s). With the 3.4 s vote travel above that is about 8 s against 23 s.
- Not measured: the other two signers' own links, and how often a stall like the one above happens
  (a few dozen blocks say little about that). A signer can start with `--wait-secs 35`, which moves the
  safety limit to 28 s and the lock bound from 29 s to 24 s.

## 12. Known limits of this build, accepted as they are, with the reason

- A node moved by a lock rebuilds its state while holding its main lock (it answers nothing for that
  moment). The same happens today when a heavier branch wins.
- A reply with votes can be larger than the question. It is bounded (1,024 votes a message, 4 lock
  messages a connection).
- Between two polls the tip can be replaced by a sibling and by its child at once and look like one new
  block. A sibling of equal work never replaces a tip by today's rules; only a lock switch does that,
  and then the height is already locked.
- S3's "without a break" is seen once a second. A break shorter than `T_poll` can be missed; the safety
  condition already carries `T_poll`.
- The lock store, when stale, can steer which stored chain a node starts on before it has heard from
  peers. Peers' votes correct it.
- More than 16 signers are refused by the release (the node's store has room for that many).
- A signer's node that states more work than it has keeps the other signers silent for as long as it
  does. One faulty signer's node can so stop locks from forming; it cannot make a wrong one. Locks then
  stall as in C4 until its operator fixes it or a release drops it.
- With only its own sessions counting, a signer's node no longer learns that another is ahead at the
  moment that one pushes a block to it; it learns it at its own next session to it, or when the block
  shows as being checked. That is part of `D_blk`.
- A node that is far behind spends minutes in catch-up sessions and may open no session to another
  signer's node for more than 30 s. Its signer then counts as cut off, and the first block after the
  catch-up is not live. Such a node is not level anyway.
- "Checking a block" does not see a block still being downloaded, nor one already checked and not yet
  connected. `D_blk` covers both.
- In a long stall every exchange carries all waiting votes again (up to 256 a signer), in both kinds
  of session. That is some 100 KB a session at most with three signers.
- The mark "on a refused branch" names the tip the peer stated at the start of the session. A peer
  that changes its tip during a session, or hands over a block that is not on its own chain, is marked
  for a tip it is not on, until its next session. In a session the node opens itself, a refused block
  is one the node asked for on the way to that tip.
- The status flag `on_invalid_chain` stays set for a peer that left a refused branch and is ahead of
  this node, until this node holds that peer's tip. For that time the exchange interface leaves that
  peer's height out of its estimate of the network's height. The signer program does not read this
  flag.
- A peer whose tip is a block this node has stored on a branch below its floor (the node took that
  branch in before it knew the lock) is not marked until the next block of that branch is refused, or
  never if that branch stops. Until then the work it states counts. A signer does not vote while
  another signer's node is in that state and states more work than this node has; that other node
  moves once it has the votes, which it is offered in the same session, and the locked blocks, and the
  signer counts it as level again from its next session with it. The exchange interface counts such a
  peer's height until this node's height has reached it. The marking is held by a test and was seen
  in a test run.
- The exchange interface takes the height a peer states without checking it. Any peer reached lately
  that states a height above this node's keeps "caught up" false for that time. That was so before
  locks and they do not change it.
- A double vote is proved only by votes the node looks at. Votes it passes over (below its best lock;
  a third vote at a height; two votes that arrive in one batch and that neither can make a better
  lock) leave no proof on that node. Nodes that got them in another order have it.
- A window of blocks that is refused only at a block whose parent came in the same window, while there
  is a target, has had its proofs and work checked first (N2).
- Real votes of enough signers for one block, signed more than `W` apart, make no lock; sent again
  while their signers have no room left, they are checked again each time (once each, whatever the
  number of copies). Only signers can make such votes.
