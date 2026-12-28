// The contents list starts closed on small screens, where it would push the guide down.
const toc = document.querySelector('.toc details');
if (toc && matchMedia('(max-width: 60rem)').matches) toc.open = false;

for (const pre of document.querySelectorAll('pre')) {
  const text = pre.textContent.trim();
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = 'Copy';
  button.onclick = async () => {
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = 'Copied';
    } catch {
      button.textContent = 'Select and copy';
    }
    setTimeout(() => (button.textContent = 'Copy'), 2000);
  };
  pre.append(button);
}
