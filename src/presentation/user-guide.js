(() => {
  const search = document.querySelector("#guideSearch");
  const clearButtons = [
    document.querySelector("#clearSearch"),
    document.querySelector("#emptyClearSearch")
  ];
  const status = document.querySelector("#searchStatus");
  const empty = document.querySelector("#emptyState");
  const chapters = [...document.querySelectorAll("[data-chapter]")];
  const links = [...document.querySelectorAll("[data-chapter-link]")];
  const progress = document.querySelector("#readingProgress");
  const backTop = document.querySelector("#backTop");
  const themeToggle = document.querySelector("#themeToggle");
  const root = document.documentElement;
  const normalize = value => value
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLocaleLowerCase("{{LOCALE}}");
  const searchIndex = new Map(
    chapters.map(chapter => [chapter.dataset.chapter, normalize(chapter.textContent)])
  );

  function setTheme(theme) {
    const value = theme === "dark" ? "dark" : "light";
    root.dataset.theme = value;
    themeToggle.setAttribute("aria-pressed", String(value === "dark"));
    themeToggle.title = value === "dark"
      ? "{{LABEL_THEME_LIGHT}}"
      : "{{LABEL_THEME_DARK}}";
  }

  try {
    setTheme(localStorage.getItem("defender-guide-theme") || root.dataset.theme);
  } catch {
    setTheme(root.dataset.theme);
  }

  function updateSearch() {
    const terms = normalize(search.value.trim()).split(/\s+/).filter(Boolean);
    let visible = 0;
    for (const chapter of chapters) {
      const matches = terms.length === 0
        || terms.every(term => searchIndex.get(chapter.dataset.chapter).includes(term));
      chapter.hidden = !matches;
      const link = links.find(candidate =>
        candidate.dataset.chapterLink === chapter.dataset.chapter
      );
      if (link) link.hidden = !matches;
      if (matches) visible += 1;
    }
    empty.classList.toggle("visible", visible === 0);
    status.textContent = terms.length
      ? visible + "{{LABEL_HITS_MIDDLE}}" + chapters.length + "{{LABEL_HITS_SUFFIX}}"
      : chapters.length + "{{LABEL_CHAPTERS_SUFFIX}}";
  }

  function clearSearch() {
    search.value = "";
    updateSearch();
    search.focus();
  }

  async function copyText(value) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(value);
      return;
    }
    const field = document.createElement("textarea");
    field.value = value;
    field.setAttribute("readonly", "");
    field.style.position = "fixed";
    field.style.opacity = "0";
    document.body.append(field);
    field.select();
    const copied = document.execCommand("copy");
    field.remove();
    if (!copied) throw new Error("{{LABEL_COPY_ERROR}}");
  }

  search.addEventListener("input", updateSearch);
  clearButtons.forEach(button => button.addEventListener("click", clearSearch));
  document.querySelector("#focusSearch").addEventListener("click", () => search.focus());
  document.querySelector("#printGuide").addEventListener("click", () => window.print());
  backTop.addEventListener("click", () => window.scrollTo({ top: 0, behavior: "smooth" }));
  themeToggle.addEventListener("click", () => {
    const next = root.dataset.theme === "dark" ? "light" : "dark";
    setTheme(next);
    try {
      localStorage.setItem("defender-guide-theme", next);
    } catch {
      return;
    }
  });

  document.addEventListener("keydown", event => {
    const formControl = /^(INPUT|TEXTAREA|SELECT)$/u.test(document.activeElement.tagName);
    if (event.key === "/" && !formControl) {
      event.preventDefault();
      search.focus();
    }
    if (event.key === "Escape" && document.activeElement === search && search.value) {
      clearSearch();
    }
  });

  for (const button of document.querySelectorAll(".copy-code")) {
    button.addEventListener("click", async () => {
      const value = button.closest(".code-block").querySelector("code").textContent;
      try {
        await copyText(value);
        button.textContent = "{{LABEL_COPIED}}";
      } catch {
        button.textContent = "{{LABEL_COPY_UNAVAILABLE}}";
      }
      window.setTimeout(() => {
        button.textContent = "{{LABEL_COPY_CODE}}";
      }, 1600);
    });
  }

  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver(entries => {
      const visible = entries
        .filter(entry => entry.isIntersecting && !entry.target.hidden)
        .sort((left, right) =>
          left.boundingClientRect.top - right.boundingClientRect.top
        )[0];
      if (!visible) return;
      links.forEach(link => {
        const active = link.dataset.chapterLink === visible.target.dataset.chapter;
        link.classList.toggle("active", active);
        if (active) link.setAttribute("aria-current", "location");
        else link.removeAttribute("aria-current");
      });
    }, {
      rootMargin: "-18% 0px -70% 0px",
      threshold: 0
    });
    chapters.forEach(chapter => observer.observe(chapter));
  }

  function updateProgress() {
    const available = document.documentElement.scrollHeight - window.innerHeight;
    const ratio = available > 0
      ? Math.min(1, Math.max(0, window.scrollY / available))
      : 0;
    progress.style.width = String(ratio * 100) + "%";
    backTop.classList.toggle("visible", window.scrollY > 700);
  }

  window.addEventListener("scroll", updateProgress, { passive: true });
  window.addEventListener("resize", updateProgress);
  updateProgress();
})();
