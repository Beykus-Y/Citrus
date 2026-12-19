// Texts of the landing page, the header and the footer in both languages. Docs pages live
// in src/content/docs (Russian) and src/content/docs/en (English); news posts in
// src/content/news/<lang>.
//
// Each section of the landing says one thing, once: the hero the promise, the cards what
// Citrus adds to mihomo (each links to its page), the next block what stays as in mihomo,
// the mikan block how the core and the panel fit together, then where to download it and
// where to read on. Details live in the docs, not here; see site/WRITING.md.

export const links = {
	github: 'https://github.com/getmikan/Citrus',
	releases: 'https://github.com/getmikan/Citrus/releases',
	latest: 'https://github.com/getmikan/Citrus/releases/latest',
	issues: 'https://github.com/getmikan/Citrus/issues',
	license: 'https://github.com/getmikan/Citrus/blob/main/LICENSE',
	config: 'https://github.com/getmikan/Citrus/blob/main/docs/config.yaml',
	mikan: 'https://miroshka000.github.io/mikan/',
	mikanRepo: 'https://github.com/Miroshka000/mikan',
	mihomo: 'https://github.com/MetaCubeX/mihomo',
};

export const runCommand = 'citrus -d ~/.config/citrus';

export type Lang = 'ru' | 'en';

const base = import.meta.env.BASE_URL.replace(/\/$/, '');
/** A page of this site in the given language: page('en', 'news/') → /Citrus/en/news/. */
export const page = (lang: Lang, path = '') => `${base}/${lang === 'en' ? 'en/' : ''}${path}`;

export const dateFormat = (lang: Lang, date: Date) =>
	date.toLocaleDateString(lang === 'en' ? 'en-GB' : 'ru-RU', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

export const strings = {
	ru: {
		hero: {
			title: 'Ядро, которое знает каждого пользователя',
			lead: 'Citrus\u00a0— ядро mikan, наш форк mihomo. Мы научили его служить многим людям сразу: он считает трафик каждого, сам держит лимиты и принимает и Clash-, и Xray-приложения. Конфиг тот же, что у mihomo, так что ваш, скорее всего, подойдёт как есть.',
			note: 'Эта команда запускает ядро с config.yaml из указанной папки.',
			primary: 'Начать',
			secondary: 'Скачать',
			art: 'Лайм, символ Citrus',
		},
		why: {
			title: 'Что Citrus добавил к mihomo',
			lead: 'mihomo писался как клиент: одно устройство, один человек. На ноде mikan ядро работает сервером для многих людей сразу, и ему нужно знать каждого. Вот что для этого появилось в Citrus.',
			items: [
				{
					title: 'Знает каждого пользователя',
					text: 'Трафик и адреса каждого человека считаются в самом ядре. О важном, например о кончившейся квоте, ядро сообщает само, а метрики для Prometheus показывают, как идут дела.',
					path: 'start/user-stats/',
				},
				{
					title: 'Сам держит лимиты',
					text: 'Скорость, число соединений и адресов, квота и срок ограничиваются на сервере, и клиентский конфиг их не обойдёт. Когда срок кончился, можно оставить узкий доступ, чтобы человек спокойно продлил подписку.',
					path: 'start/user-limits/',
				},
				{
					title: 'Меняет пользователей на лету',
					text: 'Новый пользователь подключается сразу, у удалённого тут же закрываются соединения. Слушатель не перезапускается, и остальные ничего не замечают.',
					path: 'start/inbound-users/',
				},
				{
					title: 'Понимает Xray-приложения',
					text: 'Постквантовый REALITY, XHTTP, ECH и fallbacks работают так, как их ждут приложения на Xray. Автотесты запускают против сервера Citrus настоящие клиенты Xray, mihomo и sing-box.',
					path: 'compatibility/',
				},
				{
					title: 'Находит дорогу',
					text: 'Каскад ведёт трафик через несколько серверов и показывает, на каком звене он оборвался. Исходящий desync и дробление ClientHello помогают пройти через сети с DPI.',
					path: 'start/chains/',
				},
				{
					title: 'Закрыт по умолчанию',
					text: 'Контроллер без ключа не выходит в сеть, а обновление ядра сверяется с контрольными суммами релиза. Для сервера есть профиль без root, а код прошёл ревью безопасности и статический аудит.',
					path: 'security/',
				},
			],
		},
		same: {
			title: 'Всё, что вы знаете по mihomo, на месте',
			text: 'Тот же формат конфига, те же правила, DNS, TUN, провайдеры и группы. Дашборды вроде MetaCubeXD подключаются к контроллеру как раньше, а приложения на mihomo\u00a0— к серверу Citrus. Ушли только устаревшие протоколы, у которых давно есть замена, а несколько настроек по умолчанию стали строже.',
			more: 'Что поменять при переходе',
		},
		mikan: {
			title: 'Сделан вместе с mikan',
			text: 'Citrus и панель mikan мы делаем как одну работу. Всё, что нужно панели, от учёта трафика до смены пользователей, сделано в самом ядре, а не в обёртке вокруг него. Ноды mikan встраивают Citrus как библиотеку, а приложение Mikan для Android запускает его на телефоне. При этом у ядра свои релизы, и без панели оно работает как обычный клиент или сервер.',
			site: 'Сайт mikan',
			code: 'mikan на GitHub',
			art: 'Мандарин, символ mikan',
		},
		download: {
			title: 'Скачать',
			lead: 'Citrus\u00a0— один файл без зависимостей. Возьмите в релизах на GitHub сборку для своей системы. Для Linux есть ещё пакеты .deb, .rpm и .pkg.tar.zst со службой systemd.',
			headers: ['Система', 'Файл'],
			files: [
				['Linux, x86-64', 'citrus-linux-amd64-<версия>.gz'],
				['Linux, ARM', 'citrus-linux-arm64-<версия>.gz'],
				['Windows', 'citrus-windows-amd64-<версия>.zip'],
				['macOS, Apple Silicon', 'citrus-darwin-arm64-<версия>.gz'],
				['macOS, Intel', 'citrus-darwin-amd64-<версия>.gz'],
				['Android', 'citrus-android-arm64-v8-<версия>.gz'],
				['FreeBSD', 'citrus-freebsd-amd64-<версия>.gz'],
			],
			arch: 'Файл amd64 рассчитан на процессоры x86-64-v3: Intel Haswell, AMD Excavator и новее. Для более старых есть amd64-compatible и amd64-v2, а ещё есть сборки для armv5–v7, 386, mips, riscv64, loong64, s390x и других.',
			button: 'Все релизы',
			docs: 'Как запустить',
		},
		quick: {
			title: 'Документация',
			items: [
				{ title: 'Быстрый старт', text: 'От скачивания до первого запуска.', path: 'start/getting-started/' },
				{ title: 'Переход с mihomo', text: 'Что поменять в конфиге и что стало строже.', path: 'migration/' },
				{ title: 'Совместимость', text: 'Какие приложения подключаются к Citrus и как это проверяется.', path: 'compatibility/' },
				{ title: 'Дорожная карта', text: 'Что уже сделано и над чем мы работаем сейчас.', path: 'roadmap/' },
				{ title: 'Изменения', text: 'Каждое изменение со ссылкой на его pull request.', path: 'changelog/' },
				{ title: 'Безопасность', text: 'Как сообщить об уязвимости и что уже защищено.', path: 'security/' },
			],
		},
		news: {
			title: 'Новости',
			all: 'Все новости',
			rss: 'RSS',
		},
		header: {
			label: 'Проект',
			githubLabel: 'GitHub: исходный код Citrus',
			news: 'Новости',
			download: 'Скачать',
			downloadLabel: 'Скачать Citrus: релизы на GitHub',
			otherLanguage: 'English version',
		},
		footer: {
			label: 'Ссылки проекта',
			license: 'Citrus\u00a0— свободная программа под GNU GPL v3, форк MetaCubeX/mihomo.',
			releases: 'Релизы',
			issues: 'Сообщить о проблеме',
			mikan: 'mikan',
		},
		newsPage: {
			title: 'Новости',
			description: 'Новости Citrus: релизы, изменения в протоколах и планы.',
			empty: 'Пока новостей нет.',
			back: 'Все новости',
			feed: 'Подписаться через RSS',
		},
	},
	en: {
		hero: {
			title: 'The core that knows every user',
			lead: 'Citrus is the core of mikan, our fork of mihomo. We taught it to serve many people at once: it counts everyone’s traffic, enforces their limits itself and welcomes both Clash and Xray apps. The config is the same as mihomo’s, so yours will most likely work as it is.',
			note: 'This starts the core with the config.yaml in that folder.',
			primary: 'Get started',
			secondary: 'Download',
			art: 'A lime, the Citrus mascot',
		},
		why: {
			title: 'What Citrus adds to mihomo',
			lead: 'mihomo was written as a client: one device, one person. On a mikan node the core is a server for many people at once, and it needs to know each of them. Here is what Citrus brings for that.',
			items: [
				{
					title: 'Knows every user',
					text: 'Each person’s traffic and addresses are counted inside the core. It tells you about what matters, such as a used-up quota, on its own, and Prometheus metrics show how things are going.',
					path: 'start/user-stats/',
				},
				{
					title: 'Enforces limits itself',
					text: 'Speed, connections, addresses, quota and term are limited on the server, and no client config gets around them. When the term ends, you can leave a narrow way in, so the person can renew without a rush.',
					path: 'start/user-limits/',
				},
				{
					title: 'Changes users on the fly',
					text: 'A new user connects right away, and a removed one loses their connections at once. The listener keeps running, and nobody else notices.',
					path: 'start/inbound-users/',
				},
				{
					title: 'Speaks Xray',
					text: 'Post-quantum REALITY, XHTTP, ECH and fallbacks work the way Xray apps expect them to. Automated tests run real Xray, mihomo and sing-box clients against a Citrus server.',
					path: 'compatibility/',
				},
				{
					title: 'Finds a way through',
					text: 'A cascade carries traffic through several servers and shows which hop broke. Outbound desync and ClientHello fragmentation help get through networks with DPI.',
					path: 'start/chains/',
				},
				{
					title: 'Closed by default',
					text: 'The controller stays off the network without a key, and a core update is checked against the release checksums. Servers get a profile without root, and the code has been through a security review and a static audit.',
					path: 'security/',
				},
			],
		},
		same: {
			title: 'Everything you know from mihomo is still here',
			text: 'The same config format, the same rules, DNS, TUN, providers and groups. Dashboards such as MetaCubeXD connect to the controller as before, and mihomo apps connect to a Citrus server. Only legacy protocols with long-standing replacements are gone, and a few defaults got stricter.',
			more: 'What to change when moving',
		},
		mikan: {
			title: 'Made together with mikan',
			text: 'We build Citrus and the mikan panel as one piece of work. Everything the panel needs, from traffic accounting to changing users, is built into the core itself rather than wrapped around it. mikan nodes embed Citrus as a library, and the Mikan app for Android runs it on the phone. The core still has its own releases, and without the panel it works as an ordinary client or server.',
			site: 'mikan website',
			code: 'mikan on GitHub',
			art: 'A mandarin, the mikan mascot',
		},
		download: {
			title: 'Download',
			lead: 'Citrus is a single file with no dependencies. Take the build for your system from the GitHub releases. Linux also gets .deb, .rpm and .pkg.tar.zst packages with a systemd service.',
			headers: ['System', 'File'],
			files: [
				['Linux, x86-64', 'citrus-linux-amd64-<version>.gz'],
				['Linux, ARM', 'citrus-linux-arm64-<version>.gz'],
				['Windows', 'citrus-windows-amd64-<version>.zip'],
				['macOS, Apple Silicon', 'citrus-darwin-arm64-<version>.gz'],
				['macOS, Intel', 'citrus-darwin-amd64-<version>.gz'],
				['Android', 'citrus-android-arm64-v8-<version>.gz'],
				['FreeBSD', 'citrus-freebsd-amd64-<version>.gz'],
			],
			arch: 'The amd64 file targets x86-64-v3 processors: Intel Haswell, AMD Excavator and newer. Older ones have amd64-compatible and amd64-v2, and there are builds for armv5–v7, 386, mips, riscv64, loong64, s390x and more.',
			button: 'All releases',
			docs: 'How to run it',
		},
		quick: {
			title: 'Documentation',
			items: [
				{ title: 'Getting started', text: 'From download to the first run.', path: 'start/getting-started/' },
				{ title: 'Migrating from mihomo', text: 'What to change in your config and what got stricter.', path: 'migration/' },
				{ title: 'Compatibility', text: 'Which apps connect to Citrus and how we check it.', path: 'compatibility/' },
				{ title: 'Roadmap', text: 'What is done and what we are working on now.', path: 'roadmap/' },
				{ title: 'Changelog', text: 'Every change, with a link to its pull request.', path: 'changelog/' },
				{ title: 'Security', text: 'How to report a vulnerability and what is already protected.', path: 'security/' },
			],
		},
		news: {
			title: 'News',
			all: 'All news',
			rss: 'RSS',
		},
		header: {
			label: 'Project',
			githubLabel: 'GitHub: the Citrus source code',
			news: 'News',
			download: 'Download',
			downloadLabel: 'Download Citrus: releases on GitHub',
			otherLanguage: 'Русская версия',
		},
		footer: {
			label: 'Project links',
			license: 'Citrus is free software under the GNU GPL v3, a fork of MetaCubeX/mihomo.',
			releases: 'Releases',
			issues: 'Report a problem',
			mikan: 'mikan',
		},
		newsPage: {
			title: 'News',
			description: 'Citrus news: releases, protocol changes and plans.',
			empty: 'No news yet.',
			back: 'All news',
			feed: 'Subscribe via RSS',
		},
	},
} as const;
