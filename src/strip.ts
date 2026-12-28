/**
 * The exhibit strip: a numbered jump menu to every section of <main> and to the Challenge, in page order.
 * The number is painted by CSS from data-num, inside an aria-hidden span, so each link is
 * named by its title alone and no words sit in an aria-hidden subtree.
 */
export const EXHIBITS: ReadonlyArray<{ id: string; title: string }> = [
  { id: 'ceremony-diagram', title: 'What gets signed' },
  { id: 'register', title: 'Register a passkey' },
  { id: 'login', title: 'Log in' },
  { id: 'break-it', title: 'Break it' },
  { id: 'tamper', title: 'Try tampering with a good assertion' },
  { id: 'discoverable', title: 'Discoverable credentials and User Verification' },
  { id: 'why-phishing-fails', title: 'Why phishing fails' },
  { id: 'ceremony-steps', title: 'The ceremony at a glance' },
  { id: 'account-recovery', title: 'Account recovery' },
  { id: 'real-world', title: 'In the real world' },
  { id: 'production-gaps', title: 'What this teaching demo does not show' },
  { id: 'live-demo', title: 'Try it with a real passkey' },
  { id: 'challenge', title: 'Challenge' },
];

export function renderExhibitStrip(): HTMLElement {
  const nav = document.createElement('nav');
  nav.className = 'exhibit-strip';
  nav.setAttribute('aria-label', 'Exhibits');
  const list = document.createElement('ol');
  list.setAttribute('role', 'list');
  EXHIBITS.forEach((exhibit, index) => {
    const num = document.createElement('span');
    num.className = 'exhibit-strip-num';
    num.setAttribute('aria-hidden', 'true');
    num.dataset.num = String(index + 1).padStart(2, '0');
    const link = document.createElement('a');
    link.className = 'exhibit-strip-item';
    link.href = `#${exhibit.id}`;
    link.append(num, ` ${exhibit.title}`);
    const item = document.createElement('li');
    item.append(link);
    list.append(item);
  });
  nav.append(list);
  return nav;
}

/**
 * Underline the exhibit being read: the last one whose top has passed just under the sticky
 * top bar, where a strip link lands it (scroll-margin-top is 5rem).
 */
export function trackExhibitStrip(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
  const targets = links.map((link) => document.getElementById(link.hash.slice(1)));
  let frame = 0;
  const update = (): void => {
    frame = 0;
    let current = -1;
    targets.forEach((target, index) => {
      if (target && target.getBoundingClientRect().top <= 96) current = index;
    });
    // The last exhibit can be too short to reach the top bar: it is current at the end of the page.
    const end = document.documentElement;
    if (window.scrollY > 0 && window.scrollY + window.innerHeight >= end.scrollHeight - 2) current = targets.length - 1;
    links.forEach((link, index) => {
      if (index === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  };
  window.addEventListener(
    'scroll',
    () => {
      if (!frame) frame = requestAnimationFrame(update);
    },
    { passive: true },
  );
  update();
  // The exhibits are drawn after the page loads, so an address that names one cannot land on it by itself.
  if (links.some((link) => link.hash === window.location.hash)) {
    document.getElementById(window.location.hash.slice(1))?.scrollIntoView();
  }
}
