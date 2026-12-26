// Installed by the main Linux/Windows webview. Ordinary browser documents and secondary
// windows never receive this script. The native handler also checks the exact current origin.
(() => {
    if (window !== window.top) return;
    const draw = () => {
        const invoke = window.__TAURI_INTERNALS__?.invoke;
        if (!invoke || document.getElementById('protocolis-window-frame')) return;
        const action = name => invoke('desktop_frame', { action: name });
        const frame = document.createElement('div');
        frame.id = 'protocolis-window-frame';
        frame.setAttribute('role', 'group');
        frame.setAttribute('aria-label', 'Window controls');
        const grip = document.createElement('div');
        grip.dataset.windowGrip = '';
        grip.setAttribute('aria-hidden', 'true');
        frame.append(grip);
        const buttons = {};
        const paths = {
            Minimize: 'M2 8h12',
            Maximize: 'M3 3h10v10H3z',
            Restore: 'M6 3V1.5h8.5V10H13 M2 5h9v9H2z',
            Close: 'm3 3 10 10 M13 3 3 13'
        };
        const labelButton = (button, label) => {
            button.title = label;
            button.setAttribute('aria-label', label);
            button.querySelector('path').setAttribute('d', paths[label]);
        };
        const update = maximized => labelButton(buttons.toggleMaximize, maximized ? 'Restore' : 'Maximize');
        // GTK gives the WM the pointer as soon as start_dragging runs. If that happens on
        // the first click, the webview never sees a second click on some floating WMs.
        let dragStart;
        grip.onpointerdown = event => {
            if (event.button !== 0) return;
            dragStart = { x: event.clientX, y: event.clientY };
            grip.setPointerCapture(event.pointerId);
        };
        grip.onpointermove = event => {
            if (!dragStart || !(event.buttons & 1)) return;
            if (Math.hypot(event.clientX - dragStart.x, event.clientY - dragStart.y) < 3) return;
            dragStart = undefined;
            grip.releasePointerCapture(event.pointerId);
            invoke('plugin:window|start_dragging').catch(() => {});
        };
        grip.onlostpointercapture = grip.onpointerup = () => { dragStart = undefined; };
        grip.ondblclick = event => {
            if (event.button === 0) action('toggleMaximize').then(update).catch(() => {});
        };
        for (const [name, label] of [['minimize', 'Minimize'], ['toggleMaximize', 'Maximize'], ['close', 'Close']]) {
            const button = document.createElement('button');
            button.type = 'button';
            button.dataset.windowAction = name;
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', '0 0 16 16');
            svg.setAttribute('aria-hidden', 'true');
            svg.append(document.createElementNS(svg.namespaceURI, 'path'));
            button.append(svg);
            labelButton(button, label);
            buttons[name] = button;
            frame.append(button);
        }

        // On GTK the WM owns the release of a native drag. WebKit can deliver the next
        // click to the old grip even though its real mouse down AND up hit the same button.
        const controlAt = target => target instanceof Element ? target.closest('button[data-window-action]') : null;
        let pressed, released;
        frame.addEventListener('mousedown', event => {
            pressed = event.button === 0 ? controlAt(event.target) : null;
            released = null;
        });
        frame.addEventListener('mouseup', event => {
            if (event.button === 0 && pressed === controlAt(event.target)) released = pressed;
            pressed = null;
        });
        frame.addEventListener('click', event => {
            const button = controlAt(event.target) ?? (event.detail && event.target === grip ? released : null);
            released = null;
            if (!button) return;
            const name = button.dataset.windowAction;
            action(name).then(value => {
                if (name === 'toggleMaximize') update(value);
            }).catch(() => {});
        });

        // On Linux closing hides the window and leaves the app running; Ctrl+Q leaves. On Windows both leave.
        window.addEventListener('keydown', event => {
            if (!event.ctrlKey || event.altKey || event.metaKey || event.shiftKey || event.key.toLowerCase() !== 'q') return;
            event.preventDefault();
            action('quit').catch(() => {});
        });

        // WebKitGTK exposes the editor Undo command but does not bind Ctrl+Z itself.
        // Let the page (including its unlock guard) and any native binding handle it first.
        if (navigator.platform.startsWith('Linux')) {
            window.addEventListener('keydown', event => {
                if (!event.ctrlKey || event.altKey || event.metaKey || event.shiftKey || event.key.toLowerCase() !== 'z') return;
                const editor = document.activeElement;
                if (!(editor instanceof HTMLElement) || editor.closest('.open')) return;
                const textField = editor instanceof HTMLTextAreaElement ||
                    editor instanceof HTMLInputElement && ['text', 'search', 'email', 'url', 'tel'].includes(editor.type);
                if (!editor.isContentEditable && (!textField || editor.readOnly)) return;
                let undone = false;
                const observe = input => { if (input.inputType === 'historyUndo') undone = true; };
                editor.addEventListener('input', observe);
                setTimeout(() => {
                    editor.removeEventListener('input', observe);
                    if (!undone && !event.defaultPrevented && document.activeElement === editor && document.queryCommandEnabled('undo')) {
                        document.execCommand('undo');
                    }
                }, 0);
            }, true);
        }

        // Constructed sheets work on the splash's self-only style policy too. The controls
        // occupy the trailing part of the existing header, including on the compact layout.
        const sheet = new CSSStyleSheet();
        sheet.replaceSync(`
            :root { --protocolis-frame-button: clamp(32px, 3.5vw, 43px); --protocolis-frame-grip: clamp(24px, 3vw, 38px); }
            #protocolis-window-frame { position: fixed; inset: 0 0 auto auto; z-index: 2147483646;
                display: flex; align-items: stretch; height: 32px; color: var(--text-color, inherit); user-select: none; }
            #protocolis-window-frame [data-window-grip] { width: var(--protocolis-frame-grip); }
            #protocolis-window-frame button { all: unset; box-sizing: border-box; display: grid; place-items: center;
                width: var(--protocolis-frame-button); height: 32px; color: inherit; background: transparent; cursor: default; }
            #protocolis-window-frame button svg { width: 13px; height: 13px; fill: none; stroke: currentColor; stroke-width: 1.3; pointer-events: none; }
            #protocolis-window-frame button:hover { background-color: rgba(128,128,128,.24); }
            #protocolis-window-frame button[data-window-action="close"]:hover { background-color: #c42b1c; color: white; }
            #protocolis-window-frame button:focus-visible { outline: 2px solid currentColor; outline-offset: -3px; }
            .details__header, .pui-settings-frame-heading {
                padding-right: calc(3 * var(--protocolis-frame-button) + var(--protocolis-frame-grip)) !important; }
            @media (max-width: 620px) {
                .app__list .list__search { padding-right: calc(3 * var(--protocolis-frame-button) + var(--protocolis-frame-grip)); }
            }
        `);
        document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
        document.body.append(frame);
        let timer;
        const sync = () => {
            clearTimeout(timer);
            timer = setTimeout(() => action('state').then(update).catch(() => {}), 32);
        };
        window.addEventListener('resize', sync);
        window.addEventListener('focus', sync);
        sync();
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', draw, { once: true });
    else draw();
})();
