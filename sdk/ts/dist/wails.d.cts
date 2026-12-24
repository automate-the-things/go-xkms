/**
 * isWailsRuntime reports whether the page is being served inside a Wails
 * desktop shell (window.go bindings / window.runtime bridge present). Web
 * UIs that ship both as a hosted SPA and as a desktop app use this to pick
 * between the REST client and native Wails bindings.
 */
export declare function isWailsRuntime(): boolean;
