/* Thin, header-free GTK4 + gtk4-layer-shell UI bridge for rootgate-agent.
 * All policy, stacking, burst grace, theme resolution, PAM, and Polkit logic lives in Blood;
 * this file strictly creates/updates GTK4 overlay widgets on the GLib main thread. */

#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Verified GLib / GObject / GIO / GTK4 / Pango / gtk4-layer-shell C ABI declarations */
typedef int gboolean;
typedef int gint;
typedef unsigned int guint;
typedef unsigned long gulong;
typedef void *gpointer;
typedef const void *gconstpointer;
typedef void (*GCallback)(void);
typedef void (*GClosureNotify)(gpointer data, gpointer closure);
typedef gboolean (*GSourceFunc)(gpointer user_data);

#define TRUE 1
#define FALSE 0

#define G_APPLICATION_NON_UNIQUE (1 << 5)
#define GTK_ORIENTATION_HORIZONTAL 0
#define GTK_ORIENTATION_VERTICAL 1
#define GTK_ALIGN_START 1
#define GTK_ALIGN_END 2
#define GTK_ALIGN_CENTER 3
#define GTK_POLICY_AUTOMATIC 1
#define GTK_POLICY_NEVER 2
#define PANGO_WRAP_WORD_CHAR 2
#define PANGO_ELLIPSIZE_END 3
#define GTK_STYLE_PROVIDER_PRIORITY_USER 800
#define GDK_KEY_Escape 0xff1b

#define GTK_LAYER_SHELL_EDGE_LEFT 0
#define GTK_LAYER_SHELL_EDGE_RIGHT 1
#define GTK_LAYER_SHELL_EDGE_TOP 2
#define GTK_LAYER_SHELL_EDGE_BOTTOM 3
#define GTK_LAYER_SHELL_LAYER_OVERLAY 3
#define GTK_LAYER_SHELL_KEYBOARD_MODE_NONE 0
#define GTK_LAYER_SHELL_KEYBOARD_MODE_EXCLUSIVE 1

/* GLib / GObject / GIO */
extern gpointer g_application_new(const char *id, int flags);
extern int g_application_run(gpointer app, int argc, char **argv);
extern void g_application_hold(gpointer app);
extern void g_application_quit(gpointer app);
extern gulong g_signal_connect_data(
    gpointer instance, const char *detailed_signal, GCallback c_handler,
    gpointer data, GClosureNotify destroy_data, int connect_flags);
extern guint g_timeout_add(guint interval, GSourceFunc function, gpointer data);
extern guint g_idle_add(GSourceFunc function, gpointer data);
extern guint g_list_model_get_n_items(gpointer list);
extern gpointer g_list_model_get_item(gpointer list, guint position);
extern void g_object_unref(gpointer object);

/* GTK4 */
extern gpointer gtk_application_new(const char *application_id, int flags);
extern gpointer gtk_application_window_new(gpointer application);
extern gpointer gtk_css_provider_new(void);
extern void gtk_css_provider_load_from_string(gpointer provider, const char *str);
extern gpointer gdk_display_get_default(void);
extern gpointer gdk_display_get_monitors(gpointer display);
extern void gtk_style_context_add_provider_for_display(gpointer display, gpointer provider, guint priority);
extern gpointer gtk_box_new(int orientation, int spacing);
extern void gtk_box_append(gpointer box, gpointer child);
extern void gtk_box_remove(gpointer box, gpointer child);
extern gpointer gtk_label_new(const char *str);
extern void gtk_label_set_text(gpointer label, const char *str);
extern void gtk_label_set_wrap(gpointer label, gboolean wrap);
extern void gtk_label_set_wrap_mode(gpointer label, int wrap_mode);
extern void gtk_label_set_max_width_chars(gpointer label, int n_chars);
extern void gtk_label_set_lines(gpointer label, int lines);
extern void gtk_label_set_ellipsize(gpointer label, int mode);
extern void gtk_label_set_xalign(gpointer label, float xalign);
extern gpointer gtk_button_new_with_label(const char *label);
extern void gtk_button_set_label(gpointer button, const char *label);
extern gpointer gtk_password_entry_new(void);
extern void gtk_password_entry_set_show_peek_icon(gpointer entry, gboolean show);
extern gpointer gtk_entry_new(void);
extern const char *gtk_editable_get_text(gpointer editable);
extern void gtk_editable_set_text(gpointer editable, const char *text);
extern gpointer gtk_scrolled_window_new(void);
extern void gtk_scrolled_window_set_policy(gpointer sw, int hpolicy, int vpolicy);
extern void gtk_scrolled_window_set_propagate_natural_height(gpointer sw, gboolean prop);
extern void gtk_scrolled_window_set_max_content_height(gpointer sw, int height);
extern void gtk_scrolled_window_set_child(gpointer sw, gpointer child);
extern gpointer gtk_separator_new(int orientation);
extern gpointer gtk_event_controller_key_new(void);
extern void gtk_widget_add_controller(gpointer widget, gpointer controller);
extern void gtk_widget_add_css_class(gpointer widget, const char *css_class);
extern void gtk_widget_remove_css_class(gpointer widget, const char *css_class);
extern void gtk_widget_set_visible(gpointer widget, gboolean visible);
extern void gtk_widget_set_sensitive(gpointer widget, gboolean sensitive);
extern void gtk_widget_set_halign(gpointer widget, int align);
extern void gtk_widget_set_valign(gpointer widget, int align);
extern void gtk_widget_set_hexpand(gpointer widget, gboolean expand);
extern void gtk_widget_set_vexpand(gpointer widget, gboolean expand);
extern gboolean gtk_widget_grab_focus(gpointer widget);
extern void gtk_window_set_title(gpointer window, const char *title);
extern void gtk_window_set_decorated(gpointer window, gboolean setting);
extern void gtk_window_set_resizable(gpointer window, gboolean resizable);
extern void gtk_window_set_child(gpointer window, gpointer child);
extern void gtk_window_present(gpointer window);
extern void gtk_window_destroy(gpointer window);

/* gtk4-layer-shell */
extern gboolean gtk_layer_is_supported(void);
extern void gtk_layer_init_for_window(gpointer window);
extern void gtk_layer_set_namespace(gpointer window, const char *name_space);
extern void gtk_layer_set_layer(gpointer window, int layer);
extern void gtk_layer_set_anchor(gpointer window, int edge, gboolean anchor_to_edge);
extern void gtk_layer_set_exclusive_zone(gpointer window, int zone);
extern void gtk_layer_set_keyboard_mode(gpointer window, int mode);
extern void gtk_layer_set_monitor(gpointer window, gpointer monitor);

/* Event push back into Blood Coordinator (defined in sys_shim.c) */
extern void rg_sys_push_ui_event_c(int32_t kind, uint64_t prompt_id, const char *text);

#define EV_UI_ALLOW  3
#define EV_UI_DENY   4
#define EV_UI_SUBMIT 5

/* Command queue from Blood Coordinator -> GTK4 Main Thread */
typedef enum {
    CMD_LOAD_CSS = 1,
    CMD_PRESENT = 2,
    CMD_STACK = 3,
    CMD_REMOVE_STACK = 4,
    CMD_SHOW_INPUT = 5,
    CMD_SET_STATUS = 6,
    CMD_SET_BUSY = 7,
    CMD_SET_RETRY = 8,
    CMD_CLOSE = 9,
    CMD_QUIT = 10,
} UiCmdKind;

typedef struct UiCmd {
    UiCmdKind kind;
    uint64_t prompt_id;
    uint64_t uval;
    int32_t flag;
    char *s1;
    char *s2;
    char *s3;
    char *s4;
    char *s5;
    char *s6;
    char *s7;
    char *s8;
    char *s9;
    struct UiCmd *next;
} UiCmd;

static pthread_mutex_t g_ui_mu = PTHREAD_MUTEX_INITIALIZER;
static UiCmd *g_cmd_head = NULL;
static UiCmd *g_cmd_tail = NULL;
static int g_ui_activated = 0;
static gpointer g_app = NULL;
static gpointer g_css_provider = NULL;

#define MAX_OVERLAY_WINS 16
#define MAX_STACK_ROWS 20

typedef struct ActiveUi {
    int active;
    uint64_t prompt_id;
    uint64_t guard_gen;
    int awaiting_input;
    int echo_mode;
    gpointer windows[MAX_OVERLAY_WINS];
    int n_windows;
    gpointer stack_rows[MAX_STACK_ROWS];
    int n_stack_rows;
    gpointer badge_label;
    gpointer commands_box;
    gpointer prompt_box;
    gpointer prompt_label;
    gpointer password_entry;
    gpointer text_entry;
    gpointer status_label;
    gpointer allow_btn;
    gpointer deny_btn;
} ActiveUi;

static ActiveUi g_active;

static char *dup_c(const uint8_t *p, size_t n) {
    char *s = (char *)malloc(n + 1);
    if (!s) return NULL;
    if (n > 0 && p != NULL) memcpy(s, p, n);
    s[n] = '\0';
    return s;
}

static void free_cmd(UiCmd *c) {
    if (!c) return;
    free(c->s1); free(c->s2); free(c->s3);
    free(c->s4); free(c->s5); free(c->s6);
    free(c->s7); free(c->s8); free(c->s9);
    free(c);
}

typedef struct GuardCtx {
    uint64_t prompt_id;
    uint64_t gen;
} GuardCtx;

static gboolean on_guard_timeout(gpointer data) {
    GuardCtx *ctx = (GuardCtx *)data;
    if (g_active.active && g_active.prompt_id == ctx->prompt_id && g_active.guard_gen == ctx->gen) {
        if (g_active.allow_btn) {
            gtk_widget_set_sensitive(g_active.allow_btn, TRUE);
        }
    }
    free(ctx);
    return FALSE;
}

static void arm_guard(uint64_t guard_ms) {
    if (guard_ms == 0 || !g_active.active || !g_active.allow_btn) return;
    g_active.guard_gen++;
    gtk_widget_set_sensitive(g_active.allow_btn, FALSE);
    GuardCtx *ctx = (GuardCtx *)malloc(sizeof(GuardCtx));
    if (!ctx) {
        gtk_widget_set_sensitive(g_active.allow_btn, TRUE);
        return;
    }
    ctx->prompt_id = g_active.prompt_id;
    ctx->gen = g_active.guard_gen;
    g_timeout_add((guint)guard_ms, on_guard_timeout, ctx);
}

static gpointer make_meta_row(const char *key, const char *val, int monospace) {
    gpointer row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_add_css_class(row, "rootgate-meta-row");
    gtk_widget_set_valign(row, GTK_ALIGN_START);

    gpointer k = gtk_label_new(key);
    gtk_widget_add_css_class(k, "rootgate-meta-key");
    gtk_widget_set_halign(k, GTK_ALIGN_START);
    gtk_label_set_xalign(k, 0.0f);
    gtk_widget_set_valign(k, GTK_ALIGN_START);

    gpointer v = gtk_label_new(val);
    gtk_widget_add_css_class(v, monospace ? "rootgate-command" : "rootgate-meta-val");
    gtk_widget_set_halign(v, GTK_ALIGN_START);
    gtk_widget_set_hexpand(v, TRUE);
    gtk_label_set_wrap(v, TRUE);
    gtk_label_set_wrap_mode(v, PANGO_WRAP_WORD_CHAR);
    gtk_label_set_max_width_chars(v, 48);
    gtk_label_set_xalign(v, 0.0f);

    gtk_box_append(row, k);
    gtk_box_append(row, v);
    return row;
}

static void configure_overlay_window(gpointer win, int keyboard_mode) {
    gtk_layer_init_for_window(win);
    gtk_layer_set_namespace(win, "rootgate");
    gtk_layer_set_layer(win, GTK_LAYER_SHELL_LAYER_OVERLAY);
    gtk_layer_set_anchor(win, GTK_LAYER_SHELL_EDGE_TOP, TRUE);
    gtk_layer_set_anchor(win, GTK_LAYER_SHELL_EDGE_BOTTOM, TRUE);
    gtk_layer_set_anchor(win, GTK_LAYER_SHELL_EDGE_LEFT, TRUE);
    gtk_layer_set_anchor(win, GTK_LAYER_SHELL_EDGE_RIGHT, TRUE);
    gtk_layer_set_exclusive_zone(win, -1);
    gtk_layer_set_keyboard_mode(win, keyboard_mode);
}

static void close_active_windows(void) {
    if (!g_active.active) return;
    g_active.active = 0;
    g_active.awaiting_input = 0;
    for (int i = 0; i < g_active.n_windows; i++) {
        if (g_active.windows[i]) {
            gtk_widget_set_visible(g_active.windows[i], FALSE);
            gtk_window_destroy(g_active.windows[i]);
            g_active.windows[i] = NULL;
        }
    }
    g_active.n_windows = 0;
    g_active.n_stack_rows = 0;
    memset(&g_active, 0, sizeof(g_active));
}

static void submit_current_input(void) {
    if (!g_active.active || !g_active.awaiting_input) return;
    gpointer ed = g_active.echo_mode ? g_active.text_entry : g_active.password_entry;
    const char *txt = ed ? gtk_editable_get_text(ed) : "";
    uint64_t pid = g_active.prompt_id;
    g_active.awaiting_input = 0;
    g_active.guard_gen++;
    if (g_active.allow_btn) gtk_widget_set_sensitive(g_active.allow_btn, FALSE);
    if (g_active.status_label) {
        gtk_widget_remove_css_class(g_active.status_label, "rootgate-error");
        gtk_label_set_text(g_active.status_label, "Verifying...");
        gtk_widget_set_visible(g_active.status_label, TRUE);
    }
    rg_sys_push_ui_event_c(EV_UI_SUBMIT, pid, txt ? txt : "");
    if (ed) gtk_editable_set_text(ed, "");
}

static gboolean on_close_request(gpointer win, gpointer user_data) {
    (void)win;
    uint64_t pid = (uint64_t)(uintptr_t)user_data;
    if (g_active.active && g_active.prompt_id == pid) {
        rg_sys_push_ui_event_c(EV_UI_DENY, pid, "Denied by user");
    }
    return TRUE; /* stop default close */
}

static gboolean on_key_pressed(gpointer ctrl, guint keyval, guint keycode, guint state, gpointer user_data) {
    (void)ctrl; (void)keycode; (void)state;
    uint64_t pid = (uint64_t)(uintptr_t)user_data;
    if (keyval == GDK_KEY_Escape && g_active.active && g_active.prompt_id == pid) {
        rg_sys_push_ui_event_c(EV_UI_DENY, pid, "Denied by user");
        return TRUE;
    }
    return FALSE;
}

static void on_deny_clicked(gpointer btn, gpointer user_data) {
    (void)btn;
    uint64_t pid = (uint64_t)(uintptr_t)user_data;
    if (g_active.active && g_active.prompt_id == pid) {
        rg_sys_push_ui_event_c(EV_UI_DENY, pid, "Denied by user");
    }
}

static void on_allow_clicked(gpointer btn, gpointer user_data) {
    (void)btn;
    uint64_t pid = (uint64_t)(uintptr_t)user_data;
    if (!g_active.active || g_active.prompt_id != pid) return;
    if (g_active.awaiting_input) {
        submit_current_input();
    } else {
        g_active.guard_gen++;
        if (g_active.allow_btn) gtk_widget_set_sensitive(g_active.allow_btn, FALSE);
        rg_sys_push_ui_event_c(EV_UI_ALLOW, pid, "");
    }
}

static void on_entry_activate(gpointer entry, gpointer user_data) {
    (void)entry;
    uint64_t pid = (uint64_t)(uintptr_t)user_data;
    if (g_active.active && g_active.prompt_id == pid) {
        submit_current_input();
    }
}

static void exec_present(UiCmd *cmd) {
    close_active_windows();
    if (!g_app) return;

    g_active.active = 1;
    g_active.prompt_id = cmd->prompt_id;
    g_active.guard_gen = 0;
    g_active.awaiting_input = 0;
    g_active.echo_mode = 0;

    gboolean use_layer = gtk_layer_is_supported();
    gpointer main_win = gtk_application_window_new(g_app);
    gtk_window_set_title(main_win, "rootgate");
    gtk_window_set_decorated(main_win, FALSE);
    gtk_window_set_resizable(main_win, TRUE);

    g_active.windows[g_active.n_windows++] = main_win;

    if (use_layer) {
        gpointer display = gdk_display_get_default();
        if (display) {
            gpointer monitors = gdk_display_get_monitors(display);
            if (monitors) {
                guint n = g_list_model_get_n_items(monitors);
                for (guint i = 0; i < n && g_active.n_windows < MAX_OVERLAY_WINS; i++) {
                    gpointer mon = g_list_model_get_item(monitors, i);
                    if (mon) {
                        gpointer dim = gtk_application_window_new(g_app);
                        gtk_window_set_decorated(dim, FALSE);
                        gtk_window_set_resizable(dim, TRUE);
                        gtk_widget_add_css_class(dim, "rootgate-backdrop");
                        gpointer empty = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
                        gtk_widget_set_hexpand(empty, TRUE);
                        gtk_widget_set_vexpand(empty, TRUE);
                        gtk_window_set_child(dim, empty);
                        configure_overlay_window(dim, GTK_LAYER_SHELL_KEYBOARD_MODE_NONE);
                        gtk_layer_set_monitor(dim, mon);
                        g_object_unref(mon);
                        g_active.windows[g_active.n_windows++] = dim;
                    }
                }
            }
        }
        gtk_widget_add_css_class(main_win, "rootgate-card-layer");
        configure_overlay_window(main_win, GTK_LAYER_SHELL_KEYBOARD_MODE_EXCLUSIVE);
    } else {
        gtk_widget_add_css_class(main_win, "rootgate-backdrop");
    }

    gpointer root_center = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_halign(root_center, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(root_center, GTK_ALIGN_CENTER);
    gtk_widget_set_hexpand(root_center, TRUE);
    gtk_widget_set_vexpand(root_center, TRUE);

    gpointer card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_add_css_class(card, "rootgate-card");

    gpointer header = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_add_css_class(header, "rootgate-header");

    gpointer header_top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_set_valign(header_top, GTK_ALIGN_CENTER);

    gpointer accent = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(accent, "rootgate-accent-bar");
    gtk_widget_set_vexpand(accent, TRUE);
    gtk_box_append(header_top, accent);

    gpointer title_col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_valign(title_col, GTK_ALIGN_CENTER);
    gtk_widget_set_hexpand(title_col, TRUE);

    gpointer badge = gtk_label_new(cmd->s1 ? cmd->s1 : "ROOT ELEVATION");
    gtk_widget_add_css_class(badge, "rootgate-badge");
    gtk_widget_set_halign(badge, GTK_ALIGN_START);

    gpointer title = gtk_label_new(cmd->s2 ? cmd->s2 : "");
    gtk_widget_add_css_class(title, "rootgate-title");
    gtk_widget_set_halign(title, GTK_ALIGN_START);
    gtk_label_set_wrap(title, TRUE);
    gtk_label_set_max_width_chars(title, 48);
    gtk_label_set_xalign(title, 0.0f);

    gtk_box_append(title_col, badge);
    gtk_box_append(title_col, title);
    gtk_box_append(header_top, title_col);

    gpointer msg_lbl = gtk_label_new(cmd->s3 ? cmd->s3 : "");
    gtk_widget_add_css_class(msg_lbl, "rootgate-message");
    gtk_widget_set_halign(msg_lbl, GTK_ALIGN_START);
    gtk_label_set_wrap(msg_lbl, TRUE);
    gtk_label_set_max_width_chars(msg_lbl, 62);
    gtk_label_set_lines(msg_lbl, 3);
    gtk_label_set_ellipsize(msg_lbl, PANGO_ELLIPSIZE_END);
    gtk_label_set_xalign(msg_lbl, 0.0f);

    gtk_box_append(header, header_top);
    gtk_box_append(header, msg_lbl);
    gtk_box_append(card, header);

    gpointer details_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_add_css_class(details_box, "rootgate-details");

    gpointer commands_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    if (cmd->s7 && cmd->s7[0] != '\0') {
        gpointer row = make_meta_row("Command", cmd->s7, 1);
        gtk_box_append(commands_box, row);
        g_active.stack_rows[g_active.n_stack_rows++] = row;
    } else {
        g_active.stack_rows[g_active.n_stack_rows++] = NULL;
    }
    gtk_box_append(details_box, commands_box);
    gtk_box_append(details_box, make_meta_row(cmd->s4 ? cmd->s4 : "Action", cmd->s5 ? cmd->s5 : "", 0));
    gtk_box_append(details_box, make_meta_row("User", cmd->s6 ? cmd->s6 : "", 0));

    gpointer scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(scroll, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_propagate_natural_height(scroll, TRUE);
    gtk_scrolled_window_set_max_content_height(scroll, 220);
    gtk_scrolled_window_set_child(scroll, details_box);
    gtk_widget_add_css_class(scroll, "rootgate-scroll");
    gtk_box_append(card, scroll);

    gpointer prompt_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_add_css_class(prompt_box, "rootgate-password-box");
    gtk_widget_set_visible(prompt_box, cmd->flag ? TRUE : FALSE);

    gpointer prompt_label = gtk_label_new("Password:");
    gtk_widget_add_css_class(prompt_label, "rootgate-meta-key");
    gtk_widget_set_halign(prompt_label, GTK_ALIGN_START);

    gpointer password_entry = gtk_password_entry_new();
    gtk_widget_add_css_class(password_entry, "rootgate-password-entry");
    gtk_password_entry_set_show_peek_icon(password_entry, TRUE);

    gpointer text_entry = gtk_entry_new();
    gtk_widget_add_css_class(text_entry, "rootgate-password-entry");
    gtk_widget_set_visible(text_entry, FALSE);

    gtk_box_append(prompt_box, prompt_label);
    gtk_box_append(prompt_box, password_entry);
    gtk_box_append(prompt_box, text_entry);
    gtk_box_append(card, prompt_box);

    gpointer status_label = gtk_label_new(NULL);
    gtk_widget_add_css_class(status_label, "rootgate-status");
    gtk_widget_set_halign(status_label, GTK_ALIGN_START);
    gtk_label_set_wrap(status_label, TRUE);
    gtk_label_set_max_width_chars(status_label, 62);
    gtk_label_set_xalign(status_label, 0.0f);
    gtk_widget_set_visible(status_label, FALSE);
    gtk_box_append(card, status_label);

    gpointer divider = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_widget_add_css_class(divider, "rootgate-divider");
    gtk_box_append(card, divider);

    gpointer footer = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_add_css_class(footer, "rootgate-footer");
    gtk_widget_set_valign(footer, GTK_ALIGN_CENTER);

    gpointer hint = gtk_label_new("Esc to deny");
    gtk_widget_add_css_class(hint, "rootgate-hint");
    gtk_widget_set_halign(hint, GTK_ALIGN_START);
    gtk_widget_set_hexpand(hint, TRUE);
    gtk_box_append(footer, hint);

    gpointer actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_widget_add_css_class(actions, "rootgate-actions");
    gtk_widget_set_halign(actions, GTK_ALIGN_END);

    gpointer deny_btn = gtk_button_new_with_label(cmd->s9 ? cmd->s9 : "Deny");
    gtk_widget_add_css_class(deny_btn, "rootgate-deny");

    gpointer allow_btn = gtk_button_new_with_label(cmd->s8 ? cmd->s8 : "Allow");
    gtk_widget_add_css_class(allow_btn, "rootgate-allow");

    gtk_box_append(actions, deny_btn);
    gtk_box_append(actions, allow_btn);
    gtk_box_append(footer, actions);
    gtk_box_append(card, footer);

    gtk_box_append(root_center, card);
    gtk_window_set_child(main_win, root_center);

    g_active.badge_label = badge;
    g_active.commands_box = commands_box;
    g_active.prompt_box = prompt_box;
    g_active.prompt_label = prompt_label;
    g_active.password_entry = password_entry;
    g_active.text_entry = text_entry;
    g_active.status_label = status_label;
    g_active.allow_btn = allow_btn;
    g_active.deny_btn = deny_btn;

    gpointer pid_ptr = (gpointer)(uintptr_t)cmd->prompt_id;
    for (int i = 0; i < g_active.n_windows; i++) {
        g_signal_connect_data(g_active.windows[i], "close-request", (GCallback)on_close_request, pid_ptr, NULL, 0);
    }
    gpointer key_ctrl = gtk_event_controller_key_new();
    g_signal_connect_data(key_ctrl, "key-pressed", (GCallback)on_key_pressed, pid_ptr, NULL, 0);
    gtk_widget_add_controller(main_win, key_ctrl);

    g_signal_connect_data(deny_btn, "clicked", (GCallback)on_deny_clicked, pid_ptr, NULL, 0);
    g_signal_connect_data(allow_btn, "clicked", (GCallback)on_allow_clicked, pid_ptr, NULL, 0);
    g_signal_connect_data(password_entry, "activate", (GCallback)on_entry_activate, pid_ptr, NULL, 0);
    g_signal_connect_data(text_entry, "activate", (GCallback)on_entry_activate, pid_ptr, NULL, 0);

    arm_guard(cmd->uval);

    /* Present backdrops first, primary card last (on top) */
    for (int i = g_active.n_windows - 1; i >= 0; i--) {
        gtk_window_present(g_active.windows[i]);
    }
    if (cmd->flag) {
        gtk_widget_grab_focus(password_entry);
    } else {
        gtk_widget_grab_focus(deny_btn);
    }
}

static gboolean drain_ui_cmds(gpointer user_data) {
    (void)user_data;
    for (;;) {
        pthread_mutex_lock(&g_ui_mu);
        UiCmd *cmd = g_cmd_head;
        if (cmd) {
            g_cmd_head = cmd->next;
            if (!g_cmd_head) g_cmd_tail = NULL;
        }
        pthread_mutex_unlock(&g_ui_mu);
        if (!cmd) break;

        switch (cmd->kind) {
            case CMD_LOAD_CSS:
                if (g_css_provider && cmd->s1) {
                    gtk_css_provider_load_from_string(g_css_provider, cmd->s1);
                }
                break;
            case CMD_PRESENT:
                exec_present(cmd);
                break;
            case CMD_STACK:
                if (g_active.active && g_active.prompt_id == cmd->prompt_id && g_active.n_stack_rows < MAX_STACK_ROWS) {
                    gpointer row = make_meta_row(cmd->s1 ? cmd->s1 : "#", cmd->s2 ? cmd->s2 : "", 1);
                    gtk_box_append(g_active.commands_box, row);
                    g_active.stack_rows[g_active.n_stack_rows++] = row;
                    if (cmd->s3) gtk_label_set_text(g_active.badge_label, cmd->s3);
                    if (cmd->s4) gtk_button_set_label(g_active.allow_btn, cmd->s4);
                    if (cmd->s5) gtk_button_set_label(g_active.deny_btn, cmd->s5);
                    arm_guard(cmd->uval);
                }
                break;
            case CMD_REMOVE_STACK:
                if (g_active.active && g_active.prompt_id == cmd->prompt_id) {
                    int pos = (int)cmd->uval;
                    if (pos >= 0 && pos < g_active.n_stack_rows) {
                        if (g_active.stack_rows[pos]) {
                            gtk_box_remove(g_active.commands_box, g_active.stack_rows[pos]);
                        }
                        for (int j = pos + 1; j < g_active.n_stack_rows; j++) {
                            g_active.stack_rows[j - 1] = g_active.stack_rows[j];
                        }
                        g_active.n_stack_rows--;
                    }
                    if (cmd->s1) gtk_label_set_text(g_active.badge_label, cmd->s1);
                    if (cmd->s2) gtk_button_set_label(g_active.allow_btn, cmd->s2);
                    if (cmd->s3) gtk_button_set_label(g_active.deny_btn, cmd->s3);
                }
                break;
            case CMD_SHOW_INPUT:
                if (g_active.active && g_active.prompt_id == cmd->prompt_id) {
                    g_active.awaiting_input = 1;
                    g_active.echo_mode = cmd->flag ? 1 : 0;
                    gtk_label_set_text(g_active.prompt_label, cmd->s1 ? cmd->s1 : "Password:");
                    gtk_widget_set_visible(g_active.prompt_box, TRUE);
                    gtk_widget_set_visible(g_active.password_entry, cmd->flag ? FALSE : TRUE);
                    gtk_widget_set_visible(g_active.text_entry, cmd->flag ? TRUE : FALSE);
                    gtk_widget_set_visible(g_active.status_label, FALSE);
                    gtk_button_set_label(g_active.allow_btn, "Authenticate");
                    gtk_widget_set_sensitive(g_active.allow_btn, TRUE);
                    gtk_widget_grab_focus(cmd->flag ? g_active.text_entry : g_active.password_entry);
                }
                break;
            case CMD_SET_STATUS:
                if (g_active.active && g_active.prompt_id == cmd->prompt_id) {
                    if (cmd->flag) {
                        gtk_widget_add_css_class(g_active.status_label, "rootgate-error");
                    } else {
                        gtk_widget_remove_css_class(g_active.status_label, "rootgate-error");
                    }
                    gtk_label_set_text(g_active.status_label, cmd->s1 ? cmd->s1 : "");
                    gtk_widget_set_visible(g_active.status_label, TRUE);
                }
                break;
            case CMD_SET_BUSY:
                if (g_active.active && g_active.prompt_id == cmd->prompt_id) {
                    g_active.awaiting_input = 0;
                    g_active.guard_gen++;
                    gtk_widget_set_sensitive(g_active.allow_btn, FALSE);
                    gtk_widget_set_visible(g_active.prompt_box, FALSE);
                    gtk_editable_set_text(g_active.password_entry, "");
                    gtk_editable_set_text(g_active.text_entry, "");
                    gtk_widget_remove_css_class(g_active.status_label, "rootgate-error");
                    gtk_label_set_text(g_active.status_label, cmd->s1 ? cmd->s1 : "Authorizing...");
                    gtk_widget_set_visible(g_active.status_label, TRUE);
                }
                break;
            case CMD_SET_RETRY:
                if (g_active.active && g_active.prompt_id == cmd->prompt_id) {
                    g_active.awaiting_input = 0;
                    gtk_widget_set_visible(g_active.prompt_box, FALSE);
                    gtk_editable_set_text(g_active.password_entry, "");
                    gtk_editable_set_text(g_active.text_entry, "");
                    gtk_widget_add_css_class(g_active.status_label, "rootgate-error");
                    gtk_label_set_text(g_active.status_label, cmd->s1 ? cmd->s1 : "Authentication failed");
                    gtk_widget_set_visible(g_active.status_label, TRUE);
                    gtk_button_set_label(g_active.allow_btn, "Retry");
                    gtk_widget_set_sensitive(g_active.allow_btn, TRUE);
                }
                break;
            case CMD_CLOSE:
                close_active_windows();
                break;
            case CMD_QUIT:
                close_active_windows();
                if (g_app) {
                    g_application_quit(g_app);
                }
                break;
        }
        free_cmd(cmd);
    }
    return FALSE;
}

static void enqueue_cmd(UiCmd *cmd) {
    pthread_mutex_lock(&g_ui_mu);
    if (g_cmd_tail) {
        g_cmd_tail->next = cmd;
    } else {
        g_cmd_head = cmd;
    }
    g_cmd_tail = cmd;
    int ready = g_ui_activated;
    pthread_mutex_unlock(&g_ui_mu);
    if (ready) {
        g_idle_add(drain_ui_cmds, NULL);
    }
}

static void on_app_activate(gpointer app, gpointer user_data) {
    (void)user_data;
    g_app = app;
    /* Hold app in both daemon and demo modes so GtkApplication never exits before
     * the coordinator thread enqueues CMD_PRESENT; CMD_QUIT calls g_application_quit(). */
    g_application_hold(app);
    g_css_provider = gtk_css_provider_new();
    gpointer display = gdk_display_get_default();
    if (display && g_css_provider) {
        gtk_style_context_add_provider_for_display(display, g_css_provider, GTK_STYLE_PROVIDER_PRIORITY_USER);
    }
    pthread_mutex_lock(&g_ui_mu);
    g_ui_activated = 1;
    pthread_mutex_unlock(&g_ui_mu);
    drain_ui_cmds(NULL);
}

/* Public FFI functions invoked by Blood */
int32_t rg_ui_run(const uint8_t *app_id_ptr, size_t app_id_len, int32_t is_demo) {
    (void)is_demo;
    char *app_id = dup_c(app_id_ptr, app_id_len);
    if (!app_id) return 1;
    gpointer app = gtk_application_new(app_id, G_APPLICATION_NON_UNIQUE);
    free(app_id);
    if (!app) return 1;
    g_signal_connect_data(app, "activate", (GCallback)on_app_activate, NULL, NULL, 0);
    int rc = g_application_run(app, 0, NULL);
    g_object_unref(app);
    return (int32_t)rc;
}

void rg_ui_load_css(const uint8_t *css, size_t len) {
    UiCmd *c = (UiCmd *)calloc(1, sizeof(UiCmd));
    if (!c) return;
    c->kind = CMD_LOAD_CSS;
    c->s1 = dup_c(css, len);
    enqueue_cmd(c);
}

void rg_ui_present(
    uint64_t prompt_id,
    uint64_t guard_ms,
    int32_t show_password,
    const uint8_t *badge, size_t badge_len,
    const uint8_t *headline, size_t headline_len,
    const uint8_t *message, size_t message_len,
    const uint8_t *detail_key, size_t dk_len,
    const uint8_t *detail_val, size_t dv_len,
    const uint8_t *user, size_t user_len,
    const uint8_t *cmd_text, size_t cmd_len,
    const uint8_t *allow_lbl, size_t allow_len,
    const uint8_t *deny_lbl, size_t deny_len
) {
    UiCmd *c = (UiCmd *)calloc(1, sizeof(UiCmd));
    if (!c) return;
    c->kind = CMD_PRESENT;
    c->prompt_id = prompt_id;
    c->uval = guard_ms;
    c->flag = show_password;
    c->s1 = dup_c(badge, badge_len);
    c->s2 = dup_c(headline, headline_len);
    c->s3 = dup_c(message, message_len);
    c->s4 = dup_c(detail_key, dk_len);
    c->s5 = dup_c(detail_val, dv_len);
    c->s6 = dup_c(user, user_len);
    c->s7 = dup_c(cmd_text, cmd_len);
    c->s8 = dup_c(allow_lbl, allow_len);
    c->s9 = dup_c(deny_lbl, deny_len);
    enqueue_cmd(c);
}

void rg_ui_stack_row(
    uint64_t prompt_id,
    uint64_t guard_ms,
    const uint8_t *idx_lbl, size_t idx_len,
    const uint8_t *cmd_text, size_t cmd_len,
    const uint8_t *badge, size_t badge_len,
    const uint8_t *allow_lbl, size_t allow_len,
    const uint8_t *deny_lbl, size_t deny_len
) {
    UiCmd *c = (UiCmd *)calloc(1, sizeof(UiCmd));
    if (!c) return;
    c->kind = CMD_STACK;
    c->prompt_id = prompt_id;
    c->uval = guard_ms;
    c->s1 = dup_c(idx_lbl, idx_len);
    c->s2 = dup_c(cmd_text, cmd_len);
    c->s3 = dup_c(badge, badge_len);
    c->s4 = dup_c(allow_lbl, allow_len);
    c->s5 = dup_c(deny_lbl, deny_len);
    enqueue_cmd(c);
}

void rg_ui_remove_stack_row(
    uint64_t prompt_id,
    uint64_t row_pos,
    const uint8_t *badge, size_t badge_len,
    const uint8_t *allow_lbl, size_t allow_len,
    const uint8_t *deny_lbl, size_t deny_len
) {
    UiCmd *c = (UiCmd *)calloc(1, sizeof(UiCmd));
    if (!c) return;
    c->kind = CMD_REMOVE_STACK;
    c->prompt_id = prompt_id;
    c->uval = row_pos;
    c->s1 = dup_c(badge, badge_len);
    c->s2 = dup_c(allow_lbl, allow_len);
    c->s3 = dup_c(deny_lbl, deny_len);
    enqueue_cmd(c);
}

void rg_ui_show_input(uint64_t prompt_id, const uint8_t *label, size_t len, int32_t echo_on) {
    UiCmd *c = (UiCmd *)calloc(1, sizeof(UiCmd));
    if (!c) return;
    c->kind = CMD_SHOW_INPUT;
    c->prompt_id = prompt_id;
    c->flag = echo_on;
    c->s1 = dup_c(label, len);
    enqueue_cmd(c);
}

void rg_ui_set_status(uint64_t prompt_id, const uint8_t *msg, size_t len, int32_t is_error) {
    UiCmd *c = (UiCmd *)calloc(1, sizeof(UiCmd));
    if (!c) return;
    c->kind = CMD_SET_STATUS;
    c->prompt_id = prompt_id;
    c->flag = is_error;
    c->s1 = dup_c(msg, len);
    enqueue_cmd(c);
}

void rg_ui_set_busy(uint64_t prompt_id, const uint8_t *msg, size_t len) {
    UiCmd *c = (UiCmd *)calloc(1, sizeof(UiCmd));
    if (!c) return;
    c->kind = CMD_SET_BUSY;
    c->prompt_id = prompt_id;
    c->s1 = dup_c(msg, len);
    enqueue_cmd(c);
}

void rg_ui_set_retry(uint64_t prompt_id, const uint8_t *msg, size_t len) {
    UiCmd *c = (UiCmd *)calloc(1, sizeof(UiCmd));
    if (!c) return;
    c->kind = CMD_SET_RETRY;
    c->prompt_id = prompt_id;
    c->s1 = dup_c(msg, len);
    enqueue_cmd(c);
}

void rg_ui_close(void) {
    UiCmd *c = (UiCmd *)calloc(1, sizeof(UiCmd));
    if (!c) return;
    c->kind = CMD_CLOSE;
    enqueue_cmd(c);
}

void rg_ui_quit(void) {
    UiCmd *c = (UiCmd *)calloc(1, sizeof(UiCmd));
    if (!c) return;
    c->kind = CMD_QUIT;
    enqueue_cmd(c);
}
