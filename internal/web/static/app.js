"use strict";

document.documentElement.dataset.localAssets = "ready";

const mailboxList = document.getElementById("mail-account-list");
const mailboxTemplate = document.getElementById("mail-account-template");
const addMailboxButton = document.getElementById("add-mail-account");
const g2gDeliveryMode = document.getElementById("g2g-delivery-mode");
const g2gProtection = document.getElementById("g2g-protection");

if (mailboxList && mailboxTemplate && addMailboxButton) {
  const updateMailboxControls = () => {
    addMailboxButton.disabled = mailboxList.children.length >= 5;
    for (const button of mailboxList.querySelectorAll(".remove-mail-account")) {
      button.disabled = mailboxList.children.length <= 1;
    }
  };

  addMailboxButton.addEventListener("click", () => {
    if (mailboxList.children.length >= 5) return;
    mailboxList.append(mailboxTemplate.content.cloneNode(true));
    updateMailboxControls();
  });

  mailboxList.addEventListener("click", (event) => {
    const button = event.target.closest(".remove-mail-account");
    if (!button || mailboxList.children.length <= 1) return;
    button.closest(".mail-account").remove();
    updateMailboxControls();
  });

  updateMailboxControls();
}

if (g2gDeliveryMode && g2gProtection) {
  const cmsOption = g2gProtection.querySelector('option[value="cms-smime"]');
  const updateProtectionOptions = () => {
    const mixnetSelected = g2gDeliveryMode.value === "mixnet";
    cmsOption.disabled = mixnetSelected;
    if (mixnetSelected && g2gProtection.value === "cms-smime") {
      g2gProtection.value = "hybrid-only";
    }
  };
  g2gDeliveryMode.addEventListener("change", updateProtectionOptions);
  updateProtectionOptions();
}
