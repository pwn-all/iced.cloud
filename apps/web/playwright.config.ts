import { defineConfig, devices } from '@playwright/test';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:4173';

export default defineConfig({
	testDir: '../../tests/e2e',
	fullyParallel: false,
	forbidOnly: !!process.env.CI,
	retries: process.env.CI ? 1 : 0,
	workers: 1,
	timeout: 45_000,
	expect: {
		timeout: 12_000
	},
	reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
	use: {
		baseURL,
		trace: 'on-first-retry',
		headless: true
	},
	projects: [
		{
			name: 'chromium',
			use: {
				...devices['Desktop Chrome'],
				launchOptions: {
					args: [
						'--disable-features=WebRtcHideLocalIpsWithMdns',
						'--force-webrtc-ip-handling-policy=default_public_and_private_interfaces'
					]
				}
			}
		},
		{
			name: 'firefox',
			use: {
				...devices['Desktop Firefox'],
				launchOptions: {
					firefoxUserPrefs: {
						// Required on headless IPv4-only CI runners: prevent `localhost` resolving to `::1`
						// (which causes Firefox nICEr default-address lookup to probe IPv6 2001:4860:4860::8888
						// and abort with R_FAILED on IPv4-only VMs) and allow local host/loopback ICE candidates.
						'network.dns.disableIPv6': true,
						'media.peerconnection.ice.loopback': true,
						'media.peerconnection.ice.obfuscate_host_addresses': false,
						'media.peerconnection.ice.default_address_only': false,
						'media.peerconnection.ice.no_host': false,
						'media.peerconnection.ice.proxy_only': false,
						'media.peerconnection.ice.proxy_only_if_behind_proxy': false
					}
				}
			}
		}
	]
});
