# What I would tell the practice owner

This is the practice run of a conversation I would want to have with a clinic owner who does not work in IT. The clinic is fake. The findings are the top three from the lab's packet, in the order I would raise them.

## 1. Patient files are being copied onto desktops (E-03 and E-04 in the packet)

**What I found.** Three exports (a schedule, insurance checks and intake responses) sit on the shared drive. The shared drive is locked down by group, which is good. But two computers each keep their own copy on the desktop. The copies are identical to the originals.

**Why it matters.** The shared drive controls who can open a file and keeps a record. A desktop copy has neither. If the computer is lost, or someone else uses it, the file goes with it.

**What I would ask for.** Decide whether each export is needed. Delete the desktop copies. Open the files from the shared drive instead.

**One caveat.** I found these files by their names (`patient`, `insurance`, `schedule`, `intake`). I did not read them. A file with a dull name would be missed.

## 2. A downloaded app uses a package with a bad history (E-01)

**What I found.** On the front desk computer, an app called "billing helper" depends on `node-ipc` version 10.1.1.

**Why it matters.** In March 2022 the person who maintains `node-ipc` released versions 10.1.1 and 10.1.2 with code that overwrote files on computers whose internet address placed them in Russia or Belarus. It was a protest. Version 10.1.3 removed the code. It is tracked as CVE-2022-23812. A US clinic was unlikely to lose files to that code. The lesson is that a program we trust can change under us. Nobody at the clinic chose to take that risk, and nobody would have known.

**What I would ask for.** Remove the app, or move it to a fixed version (10.1.3 or later) and scan again. Ask who installed it and why. That is probably the more useful question.

**One caveat.** A separate `node-ipc` compromise in May 2026 hit other versions (9.1.6, 9.2.3 and 12.0.1) and steals credentials. It is not what this lab plants. My list does not contain those versions, so the lab would not flag them.

## 3. Patient data goes to an AI scribe with no agreement on file (E-02)

**What I found.** The portal sent encounter details (audio, transcript, patient name, date of birth) to a scribe vendor. The vendor's business associate agreement (BAA) status is "unverified".

**Why it matters.** HIPAA expects a signed BAA before a vendor handles patient information for the clinic. If one does not exist, the clinic has a problem even if the vendor is careful.

**What I would ask for.** Pause the scribe. Get the signed BAA and the vendor's list of subprocessors. Restart once both are on file.

**One caveat.** The lab's scribe is a simulation. It writes a log line, and I planted it. The finding shows I can read that log and ask the right question. It does not show anything about a real vendor.

## What I would not say

I would not tell the owner the clinic "violates HIPAA". The packet's HIPAA lines are rough pointers to related rules. Deciding whether a rule is broken takes the practice's own policies and, often, a lawyer.
