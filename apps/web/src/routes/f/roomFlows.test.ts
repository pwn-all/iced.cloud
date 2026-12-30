import { describe, expect, it, vi } from 'vitest';
import {
	ADMISSION, FakeSocket, HOST, alertText, atForm, button, click, fetchMock, json, lastSocket,
	leaveRoom, open, openHost, submitPin, text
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

describe('room management', () => {
	function expectHostRequest(action: string) {
		const [url, init] = fetchMock.mock.calls.at(-1)!;
		expect(url).toBe(`${HOST.apiBase}/api/v1/rooms/${action}`);
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({ room_id: HOST.roomId, host_token: HOST.hostToken });
	}

	it('keeps the freeze in place on refusal and clears the warning and error on a successful unlock', async () => {
		const ws = await openHost();
		await ws.receive({ type: 'room_frozen', title: 'Locked by server', message: 'Too many attempts' });
		expect(text()).toContain('Locked by server');
		fetchMock.mockResolvedValueOnce(json({ error: { code: 'RATE_LIMITED', message: 'Wait a minute.' } }, 429));
		await click('Unlock room');
		expectHostRequest('unlock');
		expect(alertText()).toBe('Wait a minute.');
		expect(text()).toContain('Too many attempts');

		fetchMock.mockResolvedValueOnce(json({}));
		await click('Unlock room');
		expect(text()).toContain('Room unlocked for new peers');
		expect(button('Unlock room')).toBeUndefined();
		expect(alertText()).toBe('');
	});

	it('keeps hosting after a failed close and reports success on retry without restoring the room', async () => {
		const ws = await openHost();
		fetchMock.mockResolvedValueOnce(json({ error: { code: 'BUSY', message: 'Try later.' } }, 503));
		await click('Close');
		expectHostRequest('close');
		expect(alertText()).toBe('Try later.');
		expect(ws.readyState).toBe(FakeSocket.OPEN);

		fetchMock.mockResolvedValueOnce(json({}));
		await click('Close');
		expect(ws.readyState).toBe(FakeSocket.CLOSED);
		expect(text()).toContain('Room closed and ephemeral state destroyed');
		expect(text()).not.toContain('Try later.');
		await leaveRoom();
		await open();
		expect(atForm()).toBe(true);
	});
});
