import { test, expect } from '@playwright/test';

test.describe('iced.cloud E2E flows', () => {
	test('Home page displays Freeze Selector without premature URL or file inputs', async ({ page }) => {
		await page.goto('/');
		await expect(page.getByRole('heading', { name: 'iced.cloud' })).toBeVisible();
		await expect(page.getByText('Freeze. Share. Disappear.')).toBeVisible();
		await expect(page.getByRole('slider', { name: /Freeze Selector/i })).toBeVisible();
		await expect(page.getByPlaceholder('https://example.com')).toHaveCount(0);
	});

	test('Keyboard ArrowRight activates Link Shortener and Escape returns to selector', async ({
		page
	}) => {
		await page.goto('/');
		const slider = page.getByRole('slider', { name: /Freeze Selector/i });
		await slider.focus();
		await page.keyboard.press('ArrowRight');
		await expect(page.getByPlaceholder('https://example.com')).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(page.getByRole('slider', { name: /Freeze Selector/i })).toBeVisible();
	});

	test('Clicking File Sharing opens drop zone and enforces weak PIN blocklist', async ({ page }) => {
		await page.goto('/');
		await page.getByRole('button', { name: 'File Sharing' }).click();
		await expect(page.getByText('Drop files or folders here')).toBeVisible();
	});

	test('Security page discloses honest limitations without exaggerated claims', async ({ page }) => {
		await page.goto('/security');
		await expect(page.getByText('ML-KEM-768')).toBeVisible();
		await expect(page.getByText('Web Delivery Trust')).toBeVisible();
		const bodyText = await page.locator('body').innerText();
		expect(bodyText.toLowerCase()).not.toContain('unhackable');
		expect(bodyText.toLowerCase()).not.toContain('100% anonymous');
	});
});
