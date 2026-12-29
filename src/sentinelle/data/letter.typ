// The report. All its data comes from report.py, as JSON: never build Typst code from it.
#let report = json(bytes(sys.inputs.report))

// Technical values are never hyphenated, because the reader may copy them. Short words are not
// split; long ones are, between two boxes, which adds no character to the copied text.
#let value(string) = {
  set text(hyphenate: false)
  string.split(" ").map(word => {
    let letters = word.clusters()
    if letters.len() <= 40 { box(word) } else { letters.chunks(8).map(c => box(c.join())).join() }
  }).join(" ")
}
#let rich(spans) = spans.map(s => if s.value { value(s.text) } else { text(s.text) }).join()
#let title(string) = block(below: 1.3em, text(size: 14pt, style: "italic", string))
#let section(name) = heading(level: 1, name)

#set document(title: report.subject, author: report.sender)
#set text(font: "EB Garamond", size: 11.5pt, lang: "fr", region: "ch", hyphenate: true)
#set par(justify: true, leading: 0.62em, spacing: 0.95em)
#set page(
  paper: "a4",
  margin: (x: 3cm, top: 2.6cm, bottom: 2.4cm),
  footer: context if counter(page).get().first() > 1 {
    align(center, counter(page).display())
  },
)
#show heading: it => block(above: 1.5em, below: 0.7em, sticky: true, text(size: 11.5pt, it.body))

#grid(
  columns: (1fr, auto),
  [#report.sender #for line in report.sender_lines [\ #line]],
  report.date,
)
#v(1.6em)
#report.recipient.map(text).join(linebreak())
#v(1.6em)
#title(report.subject)

Bonjour,

#for paragraph in report.intro { par(rich(paragraph)) }

#if report.changes != none {
  let changes = report.changes
  section("Depuis le dernier rapport")
  let line(label, titles) = if titles.len() > 0 {
    par[#emph(label)~: #titles.map(t => [«~#rich(t)~»]).join(", ").]
  }
  line("Corrigé", changes.fixed)
  line("En amélioration", changes.better)
  line("Aggravé", changes.worse)
  line("Nouveau", changes.new)
  if (changes.fixed + changes.better + changes.worse + changes.new).len() == 0 {
    par[Rien d’important n’a changé depuis les contrôles du #changes.since.]
  }
}

#let problems(name, items) = if items.len() > 0 {
  section(name)
  for item in items {
    par[#emph(rich(item.title)). #rich(item.text)#if item.where != "" [ Concerne #item.where.]]
  }
}
#problems("À corriger en premier", report.urgent)
#problems("À prévoir ensuite", report.later)
#if report.urgent.len() + report.later.len() == 0 {
  par[Les contrôles n’ont révélé aucun problème important.]
}

#if report.in_order.len() > 0 {
  section("Ce qui est en ordre")
  par(report.in_order.map(rich).join(" "))
}

#if report.not_checked != "" {
  section("Ce que nous n’avons pas pu vérifier")
  par[Nous n’avons pas pu vérifier #report.not_checked. Cela ne veut pas dire qu’il y a un problème.]
}

#v(0.6em)
#let has-notes = report.notes.len() + report.failures.len() > 0
Les contrôles datent du #report.checked_on et s’appuient uniquement sur des informations publiques.
#if has-notes [
  Vous pouvez transférer ce document tel quel à votre prestataire informatique~: les pages suivantes
  lui sont destinées.
]

#block(breakable: false, above: 1.6em)[
  Meilleures salutations,
  #v(1.2em)
  #report.sender
]

#if has-notes {
  pagebreak()
  set par(justify: false)
  title("Notes pour le prestataire informatique")
  par[Contrôles effectués le #report.checked_on, uniquement à partir d’informations publiques.]
  for note in report.notes {
    block(above: 1.5em, breakable: false)[
      *#note.targets.map(value).join(", ")*~: #rich(note.title)
      #for seen in note.seen {
        par[#emph[Constaté]#if note.seen.len() > 1 [ sur #value(seen.target)]~: #rich(seen.text)]
      }
      #par[#emph[À faire]~: #rich(note.fix)]
    ]
  }
  if report.failures.len() > 0 {
    section("Contrôles impossibles")
    for failure in report.failures {
      par[*#value(failure.target)*~: #rich(failure.text)]
    }
  }
}
