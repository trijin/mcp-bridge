const consentPolicy = document.getElementById("oauth-consent-policy");

consentPolicy.addEventListener("formdata", ({ formData }) => {
  const choices = consentPolicy.querySelectorAll('input[name="allow"]');
  // Keep ordinary checkbox fields when they fit the form limits.
  if (formData.getAll("allow").length < 9000) return;

  const bytes = new Uint8Array(Math.ceil(choices.length / 8));
  for (const [index, choice] of choices.entries()) {
    if (choice.checked) bytes[index >> 3] |= 1 << (index & 7);
  }
  const encoded = btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  formData.set("allow_packed", encoded);
  formData.delete("allow");
});
