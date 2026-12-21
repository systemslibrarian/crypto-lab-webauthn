import { expect, test } from '@playwright/test';

for (const theme of ['dark', 'light']) {
  for (const width of [1280, 390, 320]) {
    test(`reading and idle panels reflow with saved ${theme} preference at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.addInitScript(t => localStorage.setItem('crypto-lab-theme', t), theme);
      await page.goto('./');
      const reading = page.locator('#further-reading');
      await expect(reading).toBeVisible();
      expect(await reading.evaluate(el => el.closest('main, details, [hidden]'))).toBeNull();
      await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
      for (const item of await page.locator('.playground-grid > .panel-card, .section-kicker, .table-wrap').all()) {
        if (!(await item.isVisible())) continue;
        const box = await item.boundingBox();
        expect(box).not.toBeNull();
        expect(box!.x).toBeGreaterThanOrEqual(0);
        expect(box!.x + box!.width).toBeLessThanOrEqual(width + 1);
      }
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    });
  }
}
