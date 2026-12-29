// Elenco membri: aggiungi qui i profili man mano che entrano nel clan.
// Campi: nickname, ruolo, foto (percorso immagine), giochi, ingresso.
const rosterMembers = [];

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-year]").forEach(el => el.textContent = new Date().getFullYear());
  const toggle = document.querySelector(".menu-toggle");
  const nav = document.querySelector(".main-nav");
  if (toggle && nav) toggle.addEventListener("click", () => {
    const open = nav.classList.toggle("open");
    toggle.setAttribute("aria-expanded", String(open));
  });

  // Roster ordinato secondo la gerarchia ufficiale dei ruoli Discord.
  const roleOrder = [
    "Founder", "Co-Founder", "Admin", "Moderatore", "Responsabile Operativo",
    "Caposquadra", "Veterano", "Elite", "Membro", "Recluta"
  ];
  const roster = document.getElementById("roster-content");
  if (roster && rosterMembers.length) {
    roster.innerHTML = "";
    roleOrder.forEach(role => {
      const members = rosterMembers.filter(member => member.ruolo === role);
      if (!members.length) return;
      const section = document.createElement("section");
      section.className = "roster-role";
      const heading = document.createElement("div");
      heading.className = "roster-role-heading";
      const title = document.createElement("h3");
      title.textContent = role;
      const label = document.createElement("span");
      label.textContent = "Roster ufficiale";
      heading.append(title, label);
      const cards = document.createElement("div");
      cards.className = "roster-cards";
      members.forEach(member => {
        const card = document.createElement("article");
        card.className = "roster-member";
        const photo = document.createElement("div");
        photo.className = "roster-photo";
        if (member.foto) {
          const img = document.createElement("img");
          img.src = member.foto;
          img.alt = "Foto profilo di " + member.nickname;
          photo.appendChild(img);
        } else {
          photo.textContent = (member.nickname || "iP").slice(0, 2).toUpperCase();
        }
        const roleText = document.createElement("p");
        roleText.className = "eyebrow";
        roleText.textContent = role;
        const name = document.createElement("h4");
        name.textContent = member.nickname;
        const meta = document.createElement("div");
        meta.className = "roster-meta";
        [["Giochi", member.giochi], ["Nel clan dal", member.ingresso]].forEach(([labelText, value]) => {
          if (!value) return;
          const line = document.createElement("div");
          const bold = document.createElement("b");
          bold.textContent = labelText + ": ";
          line.append(bold, document.createTextNode(value));
          meta.appendChild(line);
        });
        card.append(photo, roleText, name, meta);
        cards.appendChild(card);
      });
      section.append(heading, cards);
      roster.appendChild(section);
    });
  }

  const form = document.getElementById("apply-form");
  if (form) form.addEventListener("submit", event => {
    event.preventDefault();
    const data = new FormData(form);
    const subject = encodeURIComponent("Candidatura clan iPugliesi - " + data.get("nickname"));
    const body = encodeURIComponent(
      "Nickname: " + data.get("nickname") + "\nEtà: " + data.get("age") +
      "\nGiochi: " + data.get("games") + "\n\nPresentazione:\n" + data.get("message")
    );
    // Inserire qui l'indirizzo email ufficiale del clan quando sarà disponibile.
    window.location.href = "mailto:?subject=" + subject + "&body=" + body;
  });
});
