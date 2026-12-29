"use strict";

const upload = document.querySelector("#upload");
if (upload) {
  const input = upload.querySelector("#files");
  const drop = upload.querySelector("#drop");
  const help = upload.querySelector("#file-help");
  const title = upload.querySelector("#file-title");
  const submit = upload.querySelector("#submit-upload");
  const initial = [title.textContent, help.textContent];
  upload.classList.add("enhanced");

  function updateFiles() {
    const files = [...input.files];
    const bytes = files.reduce((sum, file) => sum + file.size, 0);
    upload.classList.toggle("ready", files.length > 0);
    upload.querySelector(".browse span").textContent = files.length ? "Change files" : "Browse files";
    title.textContent = files.length ? (files.length === 1 ? files[0].name : files.length + " files selected") : initial[0];
    const invalid = files.length > 10 || bytes > 10 * 1024 * 1024;
    submit.disabled = invalid;
    help.textContent = invalid || !files.length ? initial[1] : files.map(f => f.name).join(", ") + " · " + (bytes / 1024).toFixed(1) + " KB";
    help.classList.toggle("error", invalid);
  }

  input.addEventListener("change", updateFiles);
  drop.addEventListener("dragover", event => {
    event.preventDefault();
    drop.classList.add("over");
  });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", event => {
    event.preventDefault();
    drop.classList.remove("over");
    input.files = event.dataTransfer.files;
    updateFiles();
  });
  window.addEventListener("pageshow", updateFiles);
}

document.querySelectorAll(".analyze").forEach(form => {
  const submit = form.querySelector("button");
  const label = [...submit.childNodes];
  form.addEventListener("submit", () => {
    submit.disabled = true;
    submit.textContent = "Analyzing…";
  });
  window.addEventListener("pageshow", event => {
    if (event.persisted) {
      submit.disabled = false;
      submit.replaceChildren(...label);
    }
  });
});

const search = document.querySelector("#history-search");
search?.addEventListener("input", () => {
  let visible = 0;
  for (const row of document.querySelectorAll("[data-title]")) {
    row.hidden = !row.dataset.title.toLowerCase().includes(search.value.trim().toLowerCase());
    if (!row.hidden) visible++;
  }
  document.querySelector("#no-history").hidden = visible > 0;
});

document.addEventListener("click", event => {
  const trigger = event.target.closest("[data-open]");
  if (trigger) document.getElementById(trigger.dataset.open).showModal();
  if (event.target.closest("[data-close]")) event.target.closest("dialog").close();
  if (event.target.tagName === "DIALOG") {
    const box = event.target.getBoundingClientRect();
    if (event.clientX < box.left || event.clientX > box.right ||
        event.clientY < box.top || event.clientY > box.bottom) event.target.close();
  }
  const menu = document.querySelector(".menu[open]");
  if (menu && (!menu.contains(event.target) || event.target.closest("a"))) menu.open = false;
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape") document.querySelector(".menu[open]")?.removeAttribute("open");
});
