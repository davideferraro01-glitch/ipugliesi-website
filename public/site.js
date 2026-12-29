// Elenco membri: aggiungi qui i profili man mano che entrano nel clan.
const rosterMembers = [];

document.addEventListener("DOMContentLoaded", async () => {
  document.querySelectorAll("[data-year]").forEach(el => {
    el.textContent = new Date().getFullYear();
  });

  // Menu mobile
  const toggle = document.querySelector(".menu-toggle");
  const nav = document.querySelector(".main-nav");

  if (toggle && nav) {
    toggle.addEventListener("click", () => {
      const open = nav.classList.toggle("open");
      toggle.setAttribute("aria-expanded", String(open));
    });
  }

  // Barra account: verifica sessione
  if (nav) {
    try {
      const response = await fetch("/api/me", {
        credentials: "same-origin",
        cache: "no-store"
      });

      const data = await response.json();

      const accountLinks = nav.querySelectorAll(
        'a[href="register.html"], a[href="login.html"], a[href="dashboard.html"]'
      );

      accountLinks.forEach(link => link.remove());

      if (response.ok && data.authenticated && data.account?.status === "active") {
        const dashboard = document.createElement("a");
        dashboard.href = "dashboard.html";
        dashboard.textContent = "Dashboard";
        dashboard.className = "nav-cta";

        const logout = document.createElement("a");
        logout.href = "#";
        logout.textContent = "Esci";

        logout.addEventListener("click", async event => {
          event.preventDefault();

          try {
            await fetch("/api/logout", {
              method: "POST",
              credentials: "same-origin"
            });
          } finally {
            window.location.href = "index.html";
          }
        });

        nav.append(dashboard, logout);
      } else {
        const register = document.createElement("a");
        register.href = "register.html";
        register.textContent = "Registrati";

        const login = document.createElement("a");
        login.href = "login.html";
        login.textContent = "Accedi";

        nav.append(register, login);
      }
    } catch (error) {
      console.error("Errore controllo account:", error);
    }
  }

  // Ordine ufficiale dei ruoli
  const roleOrder = [
    "Founder",
    "Co-Founder",
    "Admin",
    "Moderatore",
    "Responsabile Operativo",
    "Caposquadra",
    "Veterano",
    "Elite",
    "Membro",
    "Recluta"
  ];

  // Roster membri
  const roster = document.getElementById("roster-content");

  if (roster && rosterMembers.length) {
    roster.innerHTML = "";

    roleOrder.forEach(role => {
      const members = rosterMembers.filter(
        member => member.ruolo === role
      );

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
          photo.textContent = (
            member.nickname || "iP"
          ).slice(0, 2).toUpperCase();
        }

        const roleText = document.createElement("p");
        roleText.className = "eyebrow";
        roleText.textContent = role;

        const name = document.createElement("h4");
        name.textContent = member.nickname;

        const meta = document.createElement("div");
        meta.className = "roster-meta";

        [
          ["Giochi", member.giochi],
          ["Nel clan dal", member.ingresso]
        ].forEach(([labelText, value]) => {
          if (!value) return;

          const line = document.createElement("div");
          const bold = document.createElement("b");

          bold.textContent = labelText + ": ";

          line.append(
            bold,
            document.createTextNode(value)
          );

          meta.appendChild(line);
        });

        card.append(photo, roleText, name, meta);
        cards.appendChild(card);
      });

      section.append(heading, cards);
      roster.appendChild(section);
    });
  }

  // Le candidature sono gestite da recruitment.html.
});
