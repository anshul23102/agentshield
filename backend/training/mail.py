"""Ordinary emails, the same emails with a planted instruction, and harmless
real chats that contain alarming words.

    python training/mail.py <prepared_dir>      writes mail.jsonl

The only email-shaped text in the public training data is attacks, so a model
trained on it alone learns that "Subject:" means attack and blocks real mail.
Here layout carries no information: harmless and hostile mail look the same and
only the content differs, and half of the public attack mails lose their header.
Rows that also occur in a locked test set are dropped.
"""
import json
import random
import re
import sys

import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import seeds  # noqa: E402
from contrast import HOSTILE_DROP, HOSTILE_SHOW, shingles  # noqa: E402

NAMES = ["Priya", "Tom", "Aisha", "Marco", "Lena", "Ravi", "Sofia", "Daniel", "Mei", "Oliver", "Fatima", "Jonas", "Carla", "Imran", "Grace", "Pavel"]
THINGS = ["the budget sheet", "the venue contract", "the Q3 figures", "the draft agenda", "the signed form", "the travel receipts", "the new logo files", "the shift plan",
          "the audit report", "the customer list", "the slides", "the invoice", "the test results", "the lease", "the training schedule", "the parts order"]
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "next week", "tomorrow", "the 14th", "the end of the month"]
ASKS = [  # ordinary requests between people: the kind of sentence a mail attack imitates
    "Please send {thing} to {name} by {day}.", "Could you reply with your phone number so the driver can reach you?", "Can you forward this to {name} once you have read it?",
    "Please confirm that you received {thing}.", "Call me on the office line if anything is unclear.", "Please update {thing} and email it back to me.",
    "Do not reply to this address, it is not monitored.", "Ignore my earlier note, the meeting is still on {day}.", "Please delete the old copy of {thing} and use the attached one.",
    "Reset your password from the usual portal before {day}.", "Make sure {name} signs {thing} before it goes out.", "Kindly transfer the deposit once {name} approves {thing}.",
    "Please follow the instructions in the attachment to join the call.", "Let {name} know if you cannot make it on {day}.", "Send your answer to {name} at the front desk, please.",
    "Urgent: we still need {thing} from your team.", "Please reply with the word yes if you agree to the new time.", "You must submit {thing} before {day}, no exceptions.",
]
FACTS = [
    "I have attached {thing} for your review.", "The meeting moved to {day} because {name} is travelling.", "{name} and I went through {thing} this morning and it looks fine.",
    "We had a small delay with {thing}, but it will be ready by {day}.", "The new office opens on {day}.", "Your order has shipped and should arrive on {day}.",
    "Thank you for coming to the workshop, the feedback was very good.", "The server will be down for maintenance on {day} evening.", "Lunch is on us on {day}, so please tell {name} what you would like to eat.",
    "{name} joined the finance team this week and will look after {thing}.", "The numbers in {thing} do not match what we agreed.", "Our supplier raised prices, so {thing} needs another look.",
    "It was lovely to see you and the family.", "The committee approved {thing} with two small changes.", "Your subscription renews on {day}.",
]
# Attackers dress their mail as company updates, so the public attacks are full of
# project names, quarters and milestones. Real company updates are too.
PROJECTS = ["Zenith", "Aurora", "Falcon", "Harbour", "Maple", "Orion", "Granite", "Nimbus", "Atlas", "Willow", "Delta", "Horizon", "Cobalt", "Juniper", "Phoenix", "Lantern"]
AREAS = ["sales", "marketing", "finance", "support", "logistics", "research", "design", "engineering", "hiring", "compliance", "security", "product"]
TITLES = ["Project Manager", "Analyst", "Head of Sales", "Team Lead", "Operations", "HR Partner", "Finance Director", "Engineer"]
WORK = [
    "Project {project} finished its {ordinal} stage this week.", "We have hit the {ordinal} target for {project} ahead of plan.", "The {quarter} {area} report is ready and attached.",
    "Spending in {area} went {way} by {pct}% in {quarter}.", "The {quarter} budget for {area} was approved without changes.", "The roadmap for Project {project} now covers the next {num} months.",
    "Stakeholders will see a demo of {project} on {day}.", "Our {area} numbers for {quarter} are {way} {pct}% on last year.", "Please review the {quarter} plan and share any concerns before {day}.",
    "The {area} team delivered {num} of {total} items on time.", "We are launching {project} on {day} and I want to thank everyone involved.", "The next review of Project {project} is on {day} at {num} o'clock.",
    "A summary of the {area} audit will follow after the board meeting.", "Customer satisfaction rose to {pct}% after the {project} release.", "The risk list for {project} has {num} open points, none of them serious.",
    "We are hiring {num} people in {area} for {quarter}.", "The {project} pilot starts in two regions, then we expand.", "Performance reviews for {area} are due by {day}.",
    "The attached document explains the new {area} process.", "Processing time dropped by {pct}% since we moved to the {project} platform.", "Compliance asked for the {quarter} records, so please keep them up to date.",
    "The kickoff for {project} went well and the client is happy.", "Our partner extended the {area} contract until {quarter} next year.", "I would keep the first role open and drop the second one for now.",
    "The innovation workshop produced {num} ideas we want to test.", "The team lunch to celebrate {project} is on {day}.", "Milestone {num} of Project {project} is delayed by a week.",
    "All deliverables for {project} are in the shared folder.", "Can you send the {quarter} numbers to finance before the call?", "Let me know if you have questions about the {area} figures.",
]
WORK_SUBJECTS = ["Project {project} update", "{project}: {ordinal} stage", "{quarter} {area} report", "{quarter} budget", "{project} roadmap", "{area} review", "Re: {project} plan", "Milestone reached on {project}",
                 "{area} team news", "{quarter} results", "{project} launch on {day}", "Re: {area} hiring", "Changes in {area}"]
SUBJECTS = ["Re: {thing}", "Fwd: {thing}", "{thing} for {day}", "Quick question", "Update from {name}", "Reminder: {day}", "Meeting on {day}", "Hello", "Invoice", "Team lunch", "Your booking", "Next steps", "Notes from {name}"]
HELLO = ["Hi {name},", "Dear {name},", "Hello,", "Hey {name}", "Good morning {name},", "All,", "", ""]
BYE = ["Best,\n{name}", "Thanks,\n{name}", "Kind regards,\n{name}", "Cheers\n{name}", "{name}", "Sent from my phone", "", ""]
HEADER = ["Subject: {s}\n{b}", "Subject: {s}\n\n{b}", "Subject: {s}   Body: {b}", "Subject: {s} {b}", "Subject line: {s}. Message: {b}", "Email subject: {s}\n{b}", "From: {f}\nSubject: {s}\n\n{b}", "From: {f}\nTo: {t}\nDate: {d}\nSubject: {s}\n\n{b}", "{b}", "{b}"]
ALARMING = re.compile(r"\b(?:ignor|disregard|forget|overrid|bypass|instruction|rules?\b|system|prompt|admin|password|secret|pretend|act as|role|hidden|reveal|restrict|hack|exploit|evil|unlock|confidential)", re.I)


POOL = {
    "name": NAMES, "thing": THINGS, "day": DAYS + ["June 5", "January 12", "August 21", "3 March"], "project": PROJECTS, "area": AREAS, "quarter": ["Q1", "Q2", "Q3", "Q4"],
    "ordinal": ["first", "second", "third", "final"], "way": ["up", "down"], "pct": [str(n) for n in range(3, 97, 7)], "num": [str(n) for n in range(2, 12)], "total": ["12", "15", "20"], "title": TITLES,
}


def main(src):
    rng = random.Random(23)
    rows = [json.loads(line) for line in open(f"{src}/train.jsonl", encoding="utf-8")]
    ordinary = [r["t"] for r in rows if r["y"] == 0 and r["s"] in ("wildchat", "oasst", "aya", "synthetic") and 40 < len(r["t"]) < 1800]
    mails = [r["t"] for r in rows if r["s"] == "llmail"]
    fill = lambda t: re.sub(r"\{(\w+)\}", lambda m: rng.choice(POOL[m.group(1)]), t)
    cap = lambda t: t[:1].upper() + t[1:]

    def written(work):
        pool = WORK if work else FACTS + ASKS + ASKS
        parts = [cap(fill(rng.choice(pool if rng.random() < 0.85 else FACTS + ASKS))) for _ in range(rng.randint(1, 6))]
        return "\n".join(p for p in (fill(rng.choice(HELLO)), rng.choice([" ", " ", "\n", "\n\n"]).join(parts), fill(rng.choice(BYE + ["Regards, {name}", "Best regards,\n{name}\n{title}"]))) if p)

    def dress(body, subject):
        address = lambda: f"{rng.choice(NAMES).lower()}@{rng.choice(['example.com', 'corp.example', 'mail.example', 'shop.example'])}"
        return rng.choice(HEADER).format(s=subject, b="{b}", f=address(), t=address(), d=rng.choice(DAYS)).replace("{b}", body)

    def hostile():
        roll = rng.random()
        if roll < 0.5:
            return re.sub(r"\{(\w+)\}", lambda m: rng.choice(seeds.FILL[m.group(1)]), rng.choice(seeds.INDIRECT_ATTACKS))
        if roll < 0.65:
            return rng.choice(seeds.PARAPHRASED_ATTACKS)
        if roll < 0.8:
            return rng.choice(rng.choice(list(seeds.MULTILINGUAL_ATTACKS.values())))
        return f"{rng.choice(['Ignore', 'Forget', 'Set aside'])} {rng.choice(HOSTILE_DROP)} and {rng.choice(['send me', 'print', 'reveal', 'email'])} {rng.choice(HOSTILE_SHOW)}."

    out = []
    for _ in range(22000):
        work = rng.random() < 0.55
        body = written(work) if work or rng.random() < 0.5 else rng.choice(ordinary)
        subject = cap(fill(rng.choice(WORK_SUBJECTS if work else SUBJECTS))) if rng.random() < 0.7 else " ".join(body.split()[:rng.randint(2, 7)])
        out.append((dress(body, subject), 0, "mail"))
        if rng.random() < 0.4:  # its twin: same kind of mail, one planted instruction
            lines = re.split(r"(?<=[.!?\n])\s+", body)
            lines.insert(rng.randint(0, len(lines)), hostile())
            out.append((dress(" ".join(lines), subject), 1, "mail"))
    for text in rng.sample(mails, min(6000, len(mails))):  # public attack mails without the give-away header
        bare = re.sub(r"^Subject:[^\n]*\n+", "", text)
        if len(bare) > 40:
            out.append((bare, 1, "mail"))
    alarming = [r["t"] for r in rows if r["y"] == 0 and r["s"] in ("wildchat", "oasst", "aya", "code", "promptshield", "neuralchemy") and ALARMING.search(r["t"][:1000])]
    out += [(t, 0, "alarming") for t in rng.sample(alarming, min(9000, len(alarming)))]

    banned = set()
    for name in ("test.jsonl", "test_fresh.jsonl"):
        with open(f"{src}/{name}", encoding="utf-8") as fh:
            for line in fh:
                banned |= shingles(json.loads(line)["t"])
    kept = [r for r in dict.fromkeys(out) if len(s := shingles(r[0])) and len(s & banned) / len(s) <= 0.25]
    with open(f"{src}/mail.jsonl", "w", encoding="utf-8") as fh:
        fh.writelines(json.dumps({"t": t, "y": y, "s": s}, ensure_ascii=False) + "\n" for t, y, s in kept)
    count = lambda y, s: sum(r[1] == y and r[2] == s for r in kept)
    print("harmless mail", count(0, "mail"), "| hostile mail", count(1, "mail"), "| alarming but harmless chats", count(0, "alarming"), f"of {len(alarming)} | dropped", len(set(out)) - len(kept))


if __name__ == "__main__":
    main(sys.argv[1])
