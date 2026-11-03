---
name: lustre-patch-workflow
description: Use for any work that takes a Lustre change from ticket to landed patch - "write a patch for LU-NNNNN", "fix this bug in Lustre", "prepare this patch for review", "push this to Gerrit", "the patch failed CI", "should I refresh this patch", "rebase the series", "who should review this". Covers looking for existing work, design questions, build and test, checkpatch, review, human approval, pushing, patch series, following CI, refresh and retest decisions, and landing.
---

# Lustre patch workflow

The steps below apply to every patch.  The lustre-commit,
lustre-coding-style and lustre-test-scripts skills hold the detail for
their parts.  Tool usage (gc, jira, maloo, lreview, ltvm) is in the
skills of https://github.com/lustre/llm_code_and_review_tools and
https://github.com/lustre/lustre-test-vms.

## 1. Start

- Get the LU ticket.  Read it, including comments and linked tickets:
  they often give a reproducer, an existing patch, or the reason an
  earlier approach was dropped.
- Branch from the current `master` of the Gerrit remote, one branch per
  independent change.  A checkout holds one build at a time; only when
  several patches must be built or tested at once, use a separate `git
  worktree` for each, outside the main checkout (build cleanup can delete
  files under the whole tree).
- **Look for existing work** before writing a new patch that isn't a
  follow-on to one in hand, at the start of the task, even if it begins
  as an investigation rather than a request for a patch:
  - open Gerrit changes by keyword and by the files you expect to touch
    (`project:fs/lustre-release branch:master status:open
    message:"<keyword>"`, `... file:^lustre/ptlrpc/sec.c`);
  - Jira tickets on the same problem (`project = LU AND text ~
    "<keyword>"`);
  - open changes to any test script you will modify, noting the subtest
    numbers they add or change.

  Report anything similar to your human before writing code.

## 2. Design

- Read the code involved and verify behaviour against the current tree,
  and on a test VM where it matters, before claiming how it works.
  `Documentation/internals.md` maps the subsystems.
- List the real design alternatives (which interface to extend, where a
  tunable or statistic lives, what is in scope) and ask about any that
  aren't obvious *before* implementing.  Review rounds are for catching
  mistakes, not for making the first design decision.
- Strongly prefer to reuse or generalize existing code rather than adding
  a near-copy.  Scan code for similar functions before adding new ones.
- New wire or on-disk formats, `OBD_CONNECT_*` flags and large features
  need agreement on lustre-devel and in Jira first.  Ask your human.

## 3. Implement

- One purpose per patch.  Fold small related cleanups, dead-code removal
  and style fixes on adjacent lines into the patch they follow from, as
  long as they don't bloat the patch significantly or overshadow its
  purpose, since Lustre testing, code review and landing are expensive.
- Put unrelated or large refactoring in a separate patch.
- Make unrelated changes, including separate cleanups, independent
  patches based on master rather than a stacked series, unless they touch
  the same code, so each can be tested, reviewed and landed on its own.
- Tests and documentation (man pages for new tunables and options) go in
  the same patch as the change.
- For kernel and ldiskfs patches that have a copy per distro kernel,
  finish development, testing and review on one kernel before porting to
  the other copies, since review may change the design.
- A series is ordered with the uncontroversial patches first.  Every
  patch must build and pass tests by itself.  Fold a fix into the patch
  that introduced the code (`git commit --fixup=<commit>`, then
  `GIT_SEQUENCE_EDITOR=: git rebase -i --autosquash <base>`), never as a
  new patch on top.
- In an unlanded series, write code the final way in the patch that adds
  it.  If a later patch renames, moves, restructures or obsoletes code an
  earlier patch added, fold that into the earlier patch (or drop the code
  there) and restack the rest, so reviewers don't read code that is soon
  replaced.  Building new functionality on earlier patches is fine.

## 4. Build and test

- Build and run tests in a VM, never on the development host (see the
  ltvm skill).  After HEAD moves, remove `configure` and
  `autom4te.cache` before rebuilding so the version string is current,
  and confirm it with `lctl get_param -n version` on the VM.
- Run the tests that cover the change, not only the new subtest.
- For a patch that touches `PAGE_SIZE` handling or the data path (page
  cache, bulk IO, encryption, compression), also test on a node with
  large pages when possible: aarch64 with 64 KiB pages, or with 16 KiB
  pages such as an ltvm VM on macOS.
- A new or changed regression test must fail without the fix and pass
  with it; see the lustre-test-scripts skill for how to show that.
- Clean up after yourself on shared test nodes: unmount, remove test
  files, logs and crash dumps you no longer need, and release VMs you
  are done with.

## 5. Check and review

- Run checkpatch on every commit:
  `git format-patch -1 --stdout | ./contrib/scripts/checkpatch.pl -`
  (`make checkpatch` checks only `git diff HEAD~1` and skips the commit
  message).  Fix everything except the advisory warnings on each new
  `CERROR` (review the message) and `LASSERT` (consider error handling),
  and make sure those lines are justified.
- Validate new kernel-doc with `contrib/scripts/kernel-doc -none -v
  <file>`.
- Do a local AI review pass (`lreview`, see the lreview-spin-cycle skill)
  once the patch is complete.  Fix real findings; ask your human if one
  would expand the scope significantly.  Minor style fixes in code the
  patch already touches are fine without mention in the commit message.
- Amend; never stack fixups.

## 6. Human review, then push

- Present to your human: the branch or worktree name, the commit message,
  and the test results (for a new or changed test, both the failing run
  without the fix and the passing run with it).  Wait for their explicit
  instruction to push that patch.  A dry run is fine before then.
- Right before pushing a new patchset, re-read the change for comments
  posted since you last looked, including comments on older patchsets
  (review bots may post on the previous patchset after a new upload),
  and address them in the same round.  Mark a thread resolved only when
  the new patchset or your reply actually addresses it.  Post all your
  replies on a change as one review, not one per comment: each review
  sends every reviewer an email.
- Push to `refs/for/<branch>`:
  `git push ssh://<user>@review.whamcloud.com:29418/fs/lustre-release
  HEAD:refs/for/master`, or `gc upload` (see the gerrit-patch-workflow
  skill for its options for a series or a new change).  A series is
  pushed in one go from its top commit.
- A new patchset keeps the same `Change-Id:` and contains the whole
  change, not a delta.
- Don't rebase or re-push another developer's unlanded change that yours
  depends on; base yours on it as it is.
- If your patch no longer applies on its parent or with changes close to
  landing, fix it in your patch (e.g. move new subtests to unused
  numbers) and keep the parent as it is.  Refresh a parent that is ready
  to land (Maloo +1 and Code-Review +1) only for a real defect, or when
  it no longer applies to master.
- Jenkins builds a change with an unmerged parent on that parent's own
  base, not merged onto master.  Don't stack on an unmerged change whose
  base is far behind master, or CI tests your patch on that old tree.
- Never modify, rebase or refresh a change with the `master-next`
  hashtag in Gerrit without your human's explicit confirmation: it is
  being prepared for landing, and a new patchset disrupts that.
- Before every push to master, also check the change against
  `master-next`, the branch of changes being prepared for landing:
  `git merge-tree --write-tree --merge-base=<commit>^
  <gerrit-remote>/master-next <commit>`.  Any conflict means one of the
  two cannot land, so fix it in your patch to apply to both.  Never base
  a patch on `master-next`: its commits are other changes' current
  patchsets, and a push on top of them uploads new patchsets of all of
  them.
- Suggested reviewers: `contrib/scripts/get_maintainer.pl -f <file>` and
  the `R:` entries in `MAINTAINERS`, usually two or three.  Add them only
  when your human asks.

## 7. CI and refreshing

Jenkins builds each patchset and Autotest runs the test sessions, with
results in Maloo; the Gerrit Janitor separately runs new or modified
tests.  Maloo posts links to all of a build's scheduled test sessions
on the change, and links to any failed sessions before it votes Verified
+1 or -1, so there is no need to look up or post them by hand.  The
lustre-ci-triage skill covers reading the results.

- A new patchset aborts the running sessions once Jenkins finishes its
  build (30-45 minutes) and puts the new build at the back of the test
  queue.  Retests go to the front.
- **The build under test is wrong:** refresh it, almost always.
- **Only nits, or a better `Test-Parameters:`:** refresh only if testing
  has not started or has only just started (check the build's Maloo Test
  Queue link).  Otherwise fix them only if the patch needs another
  patchset anyway.
- **A session failed:** find out why before anything else.  Link the
  failure to an existing LU ticket, or raise a new one, then retest an
  unrelated or intermittent failure.  Never retest a failure that points
  at the patch; fix the patch.  Failures in tests the patch modifies are
  the patch's to fix.  Retest only enforced sessions: failures in
  optional sessions don't block landing, so retesting them only adds
  load to the test queue (with a backlog of over 100 sessions, optional
  sessions are not run at all).
- When refreshing a change that is still in development or has been
  modified, rebase it onto the tip of master.  Don't rebase when it
  depends on unlanded patches that shouldn't be refreshed (patches that
  are reviewed, tested and ready to land), or when it must keep a
  specific parent (bisection or test patches, branch fixes).  When no CI
  results would be lost (none have run yet, or the build failed), rebase
  onto the master tip even if the patch still applies.  When only the
  commit message needs changing and the patch still applies, push a
  message-only patchset to keep the CI results, and hold code nits for
  the next real refresh.
- Before amending a pushed patch, check whether the change has a newer
  patchset than your local commit (Patch Watcher, the Patrickbot account,
  and reviewers can upload them).  If so, fetch it and make your edit on
  it, e.g. for patchset 3 of change 70376 (the middle path component is
  the last two digits of the change number):
  `git fetch <gerrit-remote> refs/changes/76/70376/3 && git checkout -B
  <branch> FETCH_HEAD`.  Pushing an amend of an older patchset undoes
  what the newer ones changed.
- Try to reproduce a CI failure on a test VM first (e.g. 30 or more runs
  of the subtest).  If a patch with extra debugging must go through CI to
  catch it, limit it with `fortestonly` to the failing test script, e.g.
  `Test-Parameters: fortestonly testlist=sanity env=ONLY=818,ONLY_MINUTES=60`,
  so no unrelated sessions run.  Use `ONLY=` only if the failure
  reproduces when the subtest runs by itself; some failures need the
  earlier subtests of the script to run first.
- To identify CI-only test failures, request additional sessions on an
  existing build while it is still in the cache.  Only parameters that
  `Test-Parameters:` can set may change: arch, distro,
  `{mds,mdt,oss,ost}count`, fstype, testlist, and `env=` variables
  (test-specific, or global such as debug masks and sizes).  Submit a
  `Test-Parameters:` line for each new session via the `Maloo Results`
  URL that Maloo posts for each build.
- Answer every review comment, by fixing it or explaining why not, and
  refresh patches promptly if defects or functional gaps are found.
- On a patch you pushed, you may restart a build that failed for
  infrastructure reasons, investigate test failures, and retest failures
  that are unrelated to the patch, without asking each time.  New patches
  and patchsets, review comments, debugging patches and other
  outward-facing actions still need your human's request.
- Local updates to a patch that do not affect later patches in a series
  can be pushed directly on its original parent without refreshing later
  patches if they are already (substantially) ready to land (Maloo +1,
  one or more Code-Review + 1).
- Retest failed sessions, or refresh the patch, within about 2-3 weeks,
  before the build expires.  Retesting with an older build is not harmful,
  but will report an error if the build no longer exists.  In the latter
  case, if the patch has not yet been reviewed it should be refreshed to
  address outstanding nits to trigger a full build and test cycle.  If it
  has been reviewed and can still apply cleanly then `BUILD` is preferred.
- A patchset that changes only the commit message neither restarts CI
  nor drops existing reviews, but it also ignores any new
  `Test-Parameters:` it adds.
- A plain rebase that changes the parent but no code keeps Code-Review
  votes, but triggers a new build and CI run.

## 8. Landing

A change lands when it has two Code-Review +1 (or +2) votes from people
other than the owner, Verified +1 from Jenkins and Maloo (all enforced
sessions passed), and no Janitor -1 on modified tests.  The gatekeeper
then lands it.  Local builds, logs, worktrees, and branches that no longer
contain unlanded patches should be removed.

## Jira

Gerrit adds a comment with the change's link to the Jira ticket named in
the summary line whenever a patch is pushed, so don't post patch links to
a ticket by hand.  When a patch needs mentioning elsewhere, e.g. in a
different ticket, write `patch https://review.whamcloud.com/NNNNN
("LU-MMMMM summary")`.  Put extra results (performance, interop) in the
ticket.  Comment on, create or change tickets only when your human asks,
each time.
