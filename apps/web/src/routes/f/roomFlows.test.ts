import { describe, expect, it, vi } from 'vitest';
import {
	ADMISSION, alertText, button, fetchMock, json, lastSocket, open, submitPin, text
} from './roomHelpers';

describe('save folder', () => {
	it('explains a denied write permission and only requests admission after a writable choice', async () => {
		const queryPermission = vi.fn().mockResolvedValueOnce('denied').mockResolvedValueOnce('granted');
		const picker = vi.fn().mockResolvedValue({ name: 'Inbox', queryPermission });
		vi.stubGlobal('showDirectoryPicker', picker);
		fetchMock.mockResolvedValueOnce(json(ADMISSION));
		await open();
		await submitPin();
		expect(picker).toHaveBeenCalledWith({ mode: 'readwrite' });
		expect(queryPermission).toHaveBeenCalledWith({ mode: 'readwrite' });
		expect(fetchMock).not.toHaveBeenCalled();
		expect(button('Choose Save Folder & Connect')).toBeDefined();
		expect(alertText()).toContain('Write permission to the selected folder was not granted');

		await submitPin();
		expect(picker).toHaveBeenCalledTimes(2);
		expect(alertText()).toBe('');
		expect(text()).toContain('Save folder selected: Inbox');
		lastSocket().open();
		expect(lastSocket().last('auth_peer')).toMatchObject({ admission_token: ADMISSION.admission_token });
	});
});
