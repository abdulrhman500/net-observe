// SPDX-License-Identifier: GPL-2.0-only
/* netobs-ui: Net-Observe desktop UI (raylib). Runs as a normal user
 * and talks to netobsd over its Unix socket. Usage: netobs-ui [socket-path]
 *
 * World tab: home + one dot per location, "No location" list,
 *            hover summary, live arrows.
 * LAN tab:   neighbour-table devices around home.
 */
#include <errno.h>
#include <math.h>
#include <raylib.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "coast.h"
#include "model.h"
#include "stats.h"
#include "pinch.h"

/* ---------------------------------------------------------------- font
 * raylib's built-in font is a tiny bitmap font. Load a system TTF once at a
 * large size and scale it down smoothly; every DrawText/MeasureText below
 * goes through these two wrappers. */
static Font ui_font;
static int  ui_font_ok;

static void font_load(void)
{
	static const char *paths[] = {
		"/usr/share/fonts/noto/NotoSans-Regular.ttf",
		"/usr/share/fonts/TTF/DejaVuSans.ttf",
		"/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
		"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",   /* Debian/Ubuntu */
		"/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf", /* Fedora */
	};
	for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
		if (!FileExists(paths[i])) continue;
		ui_font = LoadFontEx(paths[i], 64, NULL, 0);   /* ASCII 32..126 */
		if (ui_font.texture.id) {
			GenTextureMipmaps(&ui_font.texture);
			SetTextureFilter(ui_font.texture, TEXTURE_FILTER_TRILINEAR);
			ui_font_ok = 1;
			return;
		}
	}
	ui_font = GetFontDefault();          /* fallback: still works, just small */
}

static void ui_text(const char *t, int x, int y, int size, Color c)
{
	if (!ui_font_ok) { DrawText(t, x, y, size, c); return; }
	float fs = size * 1.15f;
	DrawTextEx(ui_font, t, (Vector2){ (float)x, (float)y - size * 0.1f }, fs, 0.5f, c);
}

static int ui_measure(const char *t, int size)
{
	if (!ui_font_ok) return MeasureText(t, size);
	return (int)MeasureTextEx(ui_font, t, size * 1.15f, 0.5f).x;
}

#define DrawText    ui_text
#define MeasureText ui_measure

#define DEFAULT_SOCK "/run/net-observe/net-observe.sock"
#define POLL_S       0.30          /* snapshot every 300 ms -> arrows within 1 s */
#define ARROW_S      0.80
#define ARROW_CAP    100           /* per second */
#define TOPBAR       46
#define SIDE_W       300
#define MAX_TIP      22

/* ---------------------------------------------------------------- colours */
static const Color C_BG    = { 14, 22, 27, 255 };
static const Color C_PANEL = { 22, 33, 40, 255 };
static const Color C_LINE  = { 52, 78, 88, 255 };
static const Color C_INK   = { 230, 236, 232, 255 };
static const Color C_SOFT  = { 140, 160, 165, 255 };
static const Color C_HOME  = { 46, 196, 182, 255 };
static const Color C_OUT   = { 46, 196, 182, 255 };
static const Color C_IN    = { 255, 122, 89, 255 };
static const Color C_DOT   = { 245, 203, 92, 255 };
static const Color C_WARN  = { 255, 190, 70, 255 };
static const Color C_GW    = { 120, 170, 255, 255 };

/* ---------------------------------------------------------------- data */
typedef struct { double lat, lon; int first, n; unsigned long long bytes; } Cluster;
typedef struct { char ip[64], mac[32], dev[32]; int gw; } LanDev;

static Host *hosts; static int nhosts, caphosts;
static Target *targets; static int ntargets, captargets;
static Cluster *clusters; static int nclusters;
static LanDev lan[512]; static int nlan;
static int has_home; static double home_lat, home_lon;
static unsigned long long tick, ev_dns, ev_tls, owners;
static int connected, sock = -1;
static char sock_path[108] = DEFAULT_SOCK, conn_err[256] = "";

/* remembered activity per IP, to spot NEW activity between snapshots */
#define SEEN_CAP 16384
typedef struct { char ip[64]; unsigned long long aout, ain; int used; } Seen;
static Seen seen[SEEN_CAP];

typedef struct { int active; double t0; double lat, lon; int out; int lan; char ip[64]; } Arrow;
static Arrow arrows[512];
static int arrows_more; static double more_until;
static double tokens = ARROW_CAP, tokens_t;

/* ---------------------------------------------------------------- helpers */
static void clean(char *s)          /* defence in depth: printable ASCII only */
{
	for (; *s; s++)
		if ((unsigned char)*s < 0x20 || (unsigned char)*s > 0x7e) *s = '?';
}

static void cpy(char *d, size_t n, const char *s)
{
	snprintf(d, n, "%s", s ? s : "");
	clean(d);
}

static const char *human(unsigned long long b)
{
	static char buf[4][24];
	static int k;
	char *o = buf[k++ & 3];
	if (b < 1000) snprintf(o, 24, "%llu B", b);                 /* every number has a unit; decimal, 1 KB = 1000 B */
	else if (b < 1000000) snprintf(o, 24, "%.1f KB", b / 1e3);
	else if (b < 1000000000ULL) snprintf(o, 24, "%.1f MB", b / 1e6);
	else snprintf(o, 24, "%.2f GB", b / 1e9);
	return o;
}

/* A count with its unit: "1 conn", "4,043 pkts", "1.2M pkts". */
static const char *unit(unsigned long long v, const char *one, const char *many)
{
	static char buf[8][40];
	static int k;
	char *o = buf[k++ & 7];
	const char *u = v == 1 ? one : many;
	if (v >= 10000000) snprintf(o, 40, "%.1fM %s", v / 1e6, u);
	else if (v >= 1000) snprintf(o, 40, "%llu,%03llu %s", v / 1000, v % 1000, u);
	else snprintf(o, 40, "%llu %s", v, u);
	return o;
}

static const char *proto_name(int p);

/* One target as text, shared by the map hover and the Stats tab. */
static void target_text(const Target *t, char *b, size_t n)
{
	snprintf(b, n, "%s %s%d %s   %s   %s in / %s out   %s in / %s out   %.60s",
		 proto_name(t->proto),
		 t->inbound ? "local:" : "", t->port, t->label,
		 unit(t->conns, "conn", "conns"), unit(t->pin, "pkt", "pkts"), unit(t->pout, "pkt", "pkts"),
		 human(t->bin), human(t->bout),
		 strcmp(t->procs, "-") ? t->procs : "process: ?");
}

static const char *proto_name(int p)
{
	switch (p) { case 6: return "TCP"; case 17: return "UDP"; case 1: return "ICMP"; case 58: return "ICMP6"; }
	static char b[16];
	snprintf(b, sizeof b, "proto%d", p);
	return b;
}

static float Vector2Distance_(Vector2 a, Vector2 b)
{
	return sqrtf((a.x - b.x) * (a.x - b.x) + (a.y - b.y) * (a.y - b.y));
}

static unsigned hash_s(const char *s)
{
	unsigned h = 2166136261u;
	while (*s) { h ^= (unsigned char)*s++; h *= 16777619u; }
	return h;
}

static Seen *seen_get(const char *ip)
{
	unsigned i = hash_s(ip) & (SEEN_CAP - 1);
	for (int p = 0; p < SEEN_CAP; p++, i = (i + 1) & (SEEN_CAP - 1)) {
		if (!seen[i].used) { seen[i].used = 1; cpy(seen[i].ip, sizeof seen[i].ip, ip); return &seen[i]; }
		if (!strcmp(seen[i].ip, ip)) return &seen[i];
	}
	memset(seen, 0, sizeof seen);   /* full: forget everything */
	return seen_get(ip);
}

/* ---------------------------------------------------------------- socket */
static int sock_connect(void)
{
	if (sock >= 0) return 0;
	sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (sock < 0) return -1;
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	snprintf(a.sun_path, sizeof a.sun_path, "%s", sock_path);
	if (connect(sock, (struct sockaddr *)&a, sizeof a)) {
		snprintf(conn_err, sizeof conn_err, "%s", strerror(errno));
		close(sock);
		sock = -1;
		return -1;
	}
	struct timeval tv = { 1, 0 };
	setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
	conn_err[0] = '\0';
	return 0;
}

static void sock_drop(const char *why)
{
	if (sock >= 0) close(sock);
	sock = -1;
	connected = 0;
	snprintf(conn_err, sizeof conn_err, "%s", why);
}

/* Send one command, return a malloc'd buffer with everything before "END\n". */
static char *request(const char *cmd)
{
	if (sock_connect()) { connected = 0; return NULL; }
	size_t l = strlen(cmd);
	if (send(sock, cmd, l, MSG_NOSIGNAL) != (ssize_t)l) { sock_drop("send failed"); return NULL; }
	size_t cap = 1 << 16, n = 0;
	char *buf = malloc(cap);
	if (!buf) return NULL;
	for (;;) {
		if (n + 4096 + 1 > cap) {
			if (cap > (64u << 20)) { free(buf); sock_drop("answer too large"); return NULL; }
			char *nb = realloc(buf, cap *= 2);
			if (!nb) { free(buf); return NULL; }
			buf = nb;
		}
		ssize_t r = recv(sock, buf + n, cap - n - 1, 0);
		if (r <= 0) { free(buf); sock_drop(r == 0 ? "service closed the connection" : strerror(errno)); return NULL; }
		n += (size_t)r;
		buf[n] = '\0';
		if (n >= 4 && !strcmp(buf + n - 4, "END\n") && (n == 4 || buf[n - 5] == '\n')) {
			buf[n - 4] = '\0';
			connected = 1;
			return buf;
		}
	}
}

/* ---------------------------------------------------------------- parsing */
static int split(char *line, char **f, int max)
{
	int n = 0;
	char *p = line;
	while (n < max) {
		f[n++] = p;
		char *t = strchr(p, '\t');
		if (!t) break;
		*t = '\0';
		p = t + 1;
	}
	return n;
}

static void fire_arrow(Host *h, int out, int is_lan);
static StatsOut stats;

static void parse_snapshot(char *buf)
{
	static int first = 1;
	nhosts = ntargets = 0;
	Host *cur = NULL;
	for (char *line = strtok(buf, "\n"); line; line = strtok(NULL, "\n")) {
		char *f[16];
		int n = split(line, f, 16);
		if (f[0][0] == 'M' && n >= 4) {
			has_home = atoi(f[1]); home_lat = atof(f[2]); home_lon = atof(f[3]);
		} else if (f[0][0] == 'S' && n >= 5) {
			tick = strtoull(f[1], 0, 10); ev_dns = strtoull(f[2], 0, 10);
			ev_tls = strtoull(f[3], 0, 10); owners = strtoull(f[4], 0, 10);
		} else if (f[0][0] == 'H' && n >= 10) {
			if (nhosts == caphosts) {
				caphosts = caphosts ? caphosts * 2 : 256;
				hosts = realloc(hosts, sizeof(Host) * (size_t)caphosts);
			}
			cur = &hosts[nhosts++];
			memset(cur, 0, sizeof *cur);
			cpy(cur->ip, sizeof cur->ip, f[1]);
			cur->has_loc = atoi(f[2]); cur->lat = atof(f[3]); cur->lon = atof(f[4]);
			cpy(cur->cc, sizeof cur->cc, f[5]); cpy(cur->city, sizeof cur->city, f[6]);
			cpy(cur->names, sizeof cur->names, f[7]);
			cur->aout = strtoull(f[8], 0, 10); cur->ain = strtoull(f[9], 0, 10);
			cur->t0 = ntargets;
		} else if (f[0][0] == 'T' && n >= 13 && cur) {
			if (ntargets == captargets) {
				captargets = captargets ? captargets * 2 : 1024;
				targets = realloc(targets, sizeof(Target) * (size_t)captargets);
			}
			Target *t = &targets[ntargets++];
			t->proto = atoi(f[1]); t->port = atoi(f[2]); t->inbound = atoi(f[3]);
			cpy(t->label, sizeof t->label, f[4]);
			t->conns = (unsigned)strtoul(f[5], 0, 10);
			t->pin = strtoull(f[6], 0, 10); t->pout = strtoull(f[7], 0, 10);
			t->bin = strtoull(f[8], 0, 10); t->bout = strtoull(f[9], 0, 10);
			t->first = strtoull(f[10], 0, 10); t->last = strtoull(f[11], 0, 10);
			cpy(t->procs, sizeof t->procs, f[12]);
			cur->nt++;
			cur->bytes += t->bin + t->bout;
		}
	}

	/* new activity since the last snapshot -> arrows */
	typedef struct { Host *h; int out; } Cand;
	static Cand cand[4096];
	int nc = 0;
	for (int i = 0; i < nhosts; i++) {
		Host *h = &hosts[i];
		Seen *s = seen_get(h->ip);
		if (!first) {
			if (h->aout > s->aout && nc < 4096) cand[nc++] = (Cand){ h, 1 };
			if (h->ain > s->ain && nc < 4096) cand[nc++] = (Cand){ h, 0 };
		}
		s->aout = h->aout;
		s->ain = h->ain;
	}
	first = 0;
	/* at most ARROW_CAP arrows per second, busiest hosts first */
	double now = GetTime();
	tokens += (now - tokens_t) * ARROW_CAP;
	if (tokens > ARROW_CAP) tokens = ARROW_CAP;
	tokens_t = now;
	if (nc > (int)tokens) {
		for (int i = 1; i < nc; i++) {        /* insertion sort by bytes, desc */
			Cand c = cand[i];
			int j = i - 1;
			while (j >= 0 && cand[j].h->bytes < c.h->bytes) { cand[j + 1] = cand[j]; j--; }
			cand[j + 1] = c;
		}
	}
	int fired = 0;
	for (int i = 0; i < nc; i++) {
		if (tokens < 1) break;
		fire_arrow(cand[i].h, cand[i].out, !cand[i].h->has_loc);
		tokens -= 1;
		fired++;
	}
	if (nc > fired) { arrows_more = nc - fired; more_until = now + 2; }

	/* hosts at the same location -> one cluster */
	nclusters = 0;
	free(clusters);
	clusters = calloc((size_t)nhosts + 1, sizeof(Cluster));
	for (int i = 0; i < nhosts; i++) {
		Host *h = &hosts[i];
		h->cluster = -1;
		if (!h->has_loc) continue;
		int c = -1;
		for (int k = 0; k < nclusters; k++)
			if (fabs(clusters[k].lat - h->lat) < 0.01 && fabs(clusters[k].lon - h->lon) < 0.01) { c = k; break; }
		if (c < 0) { c = nclusters++; clusters[c].lat = h->lat; clusters[c].lon = h->lon; }
		h->cluster = c;
		clusters[c].n++;
		clusters[c].bytes += h->bytes;
	}

	/* Stats feature: rebuild the tables from this snapshot */
	stats_build(hosts, nhosts, targets, &stats);
	static int debug_done;
	if (!debug_done && nhosts && getenv("NETOBS_DEBUG")) {
		debug_done = 1;
		for (int i = stats.v[SV_COUNTRY].first_top; i >= 0; i = stats.v[SV_COUNTRY].rows[i].next_sib) {
			const StatRow *r = &stats.v[SV_COUNTRY].rows[i];
			fprintf(stderr, "stats: %-14s ips %d doms %d conns %llu pkts %llu/%llu bytes %llu/%llu\n",
				r->key, r->n_ips, r->n_doms, r->conns, r->pin, r->pout, r->bin, r->bout);
		}
		fprintf(stderr, "stats: built in %.3f ms\n", stats.build_ms);
	}
}

static void parse_lan(char *buf)
{
	nlan = 0;
	for (char *line = strtok(buf, "\n"); line && nlan < 512; line = strtok(NULL, "\n")) {
		char *f[6];
		int split_n = split(line, f, 6);
		if (split_n >= 4 && f[0][0] == 'L') {
			cpy(lan[nlan].ip, sizeof lan[nlan].ip, f[1]);
			cpy(lan[nlan].mac, sizeof lan[nlan].mac, f[2]);
			cpy(lan[nlan].dev, sizeof lan[nlan].dev, f[3]);
			lan[nlan].gw = split_n > 4 && !strcmp(f[4], "gw");
			if (lan[nlan].gw && nlan > 0) {          /* gateway goes first: top of the circle */
				LanDev t = lan[0]; lan[0] = lan[nlan]; lan[nlan] = t;
			}
			nlan++;
		}
	}
}

static Host *host_by_ip(const char *ip)
{
	for (int i = 0; i < nhosts; i++)
		if (!strcmp(hosts[i].ip, ip)) return &hosts[i];
	return NULL;
}

/* ---------------------------------------------------------------- map view */
static float zoom = 1, panx = 0, pany = 0;
static Rectangle view;

/* Zoom the map by `factor`, keeping the point under (px, py) in place. */
static void zoom_at(float px, float py, float factor)
{
	float nz = zoom * factor;
	if (nz < 1) nz = 1;
	if (nz > 40) nz = 40;
	float cx = view.x + view.width / 2 + panx, cy = view.y + view.height / 2 + pany;
	panx += (px - cx) * (1 - nz / zoom);
	pany += (py - cy) * (1 - nz / zoom);
	zoom = nz;
	if (zoom == 1) { panx = 0; pany = 0; }
}

static Rectangle zoom_btn(int i)          /* + , - , Reset: bottom-left of the map */
{
	return (Rectangle){ view.x + 12 + i * 40.0f, view.y + view.height - 44, i == 2 ? 66.0f : 34.0f, 32 };
}

static Vector2 proj(double lat, double lon)
{
	float mw = view.width * zoom, mh = mw / 2;
	float ox = view.x + (view.width - mw) / 2 + panx;
	float oy = view.y + (view.height - mh) / 2 + pany;
	return (Vector2){ ox + (float)((lon + 180) / 360) * mw, oy + (float)((90 - lat) / 180) * mh };
}

static float dot_r(unsigned long long bytes, int n)
{
	float r = 3 + (float)log10((double)bytes + 10) * 1.3f + (n > 1 ? 2 : 0);
	return r > 14 ? 14 : r;
}

static Vector2 lan_pos(int i)
{
	Vector2 c = { view.x + view.width / 2, view.y + view.height / 2 };
	float rad = fminf(view.width, view.height) * 0.36f;
	float a = (float)i / (float)(nlan ? nlan : 1) * 2 * PI - PI / 2;
	return (Vector2){ c.x + cosf(a) * rad, c.y + sinf(a) * rad };
}

static void fire_arrow(Host *h, int out, int is_lan)
{
	for (int i = 0; i < 512; i++) {
		if (arrows[i].active) continue;
		arrows[i] = (Arrow){ 1, GetTime(), h->lat, h->lon, out, is_lan, "" };
		cpy(arrows[i].ip, sizeof arrows[i].ip, h->ip);
		return;
	}
}

/* Point at t (0..1) on a quadratic Bezier curve. Our own copy: raylib renamed
 * its version between 5.5 and 6.x, and this must build with both. */
static Vector2 bezier2(Vector2 a, Vector2 c, Vector2 b, float t)
{
	float u = 1 - t;
	return (Vector2){ u * u * a.x + 2 * u * t * c.x + t * t * b.x,
			  u * u * a.y + 2 * u * t * c.y + t * t * b.y };
}

static void draw_arrow(Vector2 home, Vector2 far, Arrow *a)
{
	float t = (float)((GetTime() - a->t0) / ARROW_S);
	if (t >= 1) { a->active = 0; return; }
	Vector2 p1 = a->out ? home : far, p3 = a->out ? far : home;
	Vector2 mid = { (p1.x + p3.x) / 2, (p1.y + p3.y) / 2 };
	float dx = p3.x - p1.x, dy = p3.y - p1.y;
	Vector2 c2 = { mid.x - dy * 0.2f, mid.y + dx * 0.2f };    /* bend the arc */
	Color col = a->out ? C_OUT : C_IN;
	Color faint = Fade(col, 0.35f * (1 - t));
	Vector2 prev = p1;
	for (int s = 1; s <= 24; s++) {
		Vector2 q = bezier2(p1, c2, p3, s / 24.0f);
		DrawLineEx(prev, q, 1.5f, faint);
		prev = q;
	}
	Vector2 head = bezier2(p1, c2, p3, t);
	DrawCircleV(head, 4, col);
}

/* ---------------------------------------------------------------- tooltip */
static char tip[MAX_TIP + 2][220];
static int ntip;

static void tip_line(const char *s)
{
	if (ntip < MAX_TIP) cpy(tip[ntip++], sizeof tip[0], s);
}

static void tip_host(const Host *h)
{
	char b[400];
	snprintf(b, sizeof b, "%s   %s %s", h->ip, h->cc, strcmp(h->city, "-") ? h->city : "");
	tip_line(b);
	if (strcmp(h->names, "-")) { snprintf(b, sizeof b, "  names: %.180s", h->names); tip_line(b); }
	for (int i = 0; i < h->nt && ntip < MAX_TIP; i++) {
		const Target *t = &targets[h->t0 + i];
		char tt[360];
		target_text(t, tt, sizeof tt);
		snprintf(b, sizeof b, "  %s", tt);
		tip_line(b);
	}
}

static void draw_tip(Vector2 m)
{
	if (!ntip) return;
	int fs = 14, w = 0, lh = 18;
	for (int i = 0; i < ntip; i++) { int tw = MeasureText(tip[i], fs); if (tw > w) w = tw; }
	Rectangle r = { m.x + 16, m.y + 16, (float)w + 20, (float)(ntip * lh + 14) };
	if (r.x + r.width > GetScreenWidth()) r.x = m.x - r.width - 16;
	if (r.y + r.height > GetScreenHeight()) r.y = (float)GetScreenHeight() - r.height - 4;
	if (r.x < 0) r.x = 0;
	if (r.y < TOPBAR) r.y = TOPBAR;
	DrawRectangleRounded(r, 0.06f, 6, Fade(C_PANEL, 0.97f));
	DrawRectangleRoundedLinesEx(r, 0.06f, 6, 1, C_LINE);
	for (int i = 0; i < ntip; i++)
		DrawText(tip[i], (int)r.x + 10, (int)r.y + 8 + i * lh, fs, i == 0 ? C_INK : C_SOFT);
}

/* ---------------------------------------------------------------- widgets */
static int button(Rectangle r, const char *txt, int on)
{
	Vector2 m = GetMousePosition();
	int hot = CheckCollisionPointRec(m, r);
	DrawRectangleRounded(r, 0.3f, 6, on ? C_HOME : (hot ? C_LINE : C_PANEL));
	DrawText(txt, (int)(r.x + (r.width - MeasureText(txt, 16)) / 2), (int)r.y + 7, 16, on ? C_BG : C_INK);
	return hot && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

/* ---------------------------------------------------------------- stats tab
 * 04-stats-feature.md. The numbers come from stats_build() (ui/stats.c);
 * this part only sorts, lays out and draws them. */
enum { COL_NAME, COL_IPS, COL_DOMS, COL_CONNS, COL_POUT, COL_PIN, COL_BOUT, COL_BIN,
       COL_PROTO, COL_PROG, COL_N, COL_BYTES = -1 };
static const char *col_title[COL_N] = { "Name", "IPs", "Domains", "Conns", "Packets out", "Packets in",
					"Bytes out", "Bytes in", "Protocols (share of bytes)", "Programs" };
static const int col_w[COL_N] = { 0, 70, 96, 90, 110, 110, 92, 92, 210, 170 };   /* 0 = fills */
static const char *view_title[SV_N] = { "Countries", "Cities", "Domains", "IPs" };

static int sview = SV_COUNTRY, scol = COL_BYTES, sdesc = 1;
static float sscroll;
static uint64_t sexp[1024]; static int nsexp;      /* expanded row ids */
static uint64_t sgoto;                             /* row to scroll to */

typedef struct { int row, target, level; } Line;   /* one drawn line: a stats row or a target */
static Line *lines; static int nlines, caplines;

static int exp_has(uint64_t id)
{
	for (int i = 0; i < nsexp; i++) if (sexp[i] == id) return 1;
	return 0;
}

static void exp_set(uint64_t id, int on)
{
	for (int i = 0; i < nsexp; i++)
		if (sexp[i] == id) { if (!on) sexp[i] = sexp[--nsexp]; return; }
	if (on && nsexp < 1024) sexp[nsexp++] = id;
}

static unsigned long long row_val(const StatRow *r, int col)
{
	switch (col) {
	case COL_IPS: return (unsigned long long)r->n_ips;
	case COL_DOMS: return (unsigned long long)r->n_doms;
	case COL_CONNS: return r->conns;
	case COL_POUT: return r->pout;
	case COL_PIN: return r->pin;
	case COL_BOUT: return r->bout;
	case COL_BIN: return r->bin;
	default: return r->bin + r->bout;
	}
}

static int cmp_rows(const void *a, const void *b)
{
	const StatRow *x = &stats.v[sview].rows[*(const int *)a];
	const StatRow *y = &stats.v[sview].rows[*(const int *)b];
	int c;
	if (scol == COL_NAME) c = strcmp(x->key, y->key);
	else {
		unsigned long long vx = row_val(x, scol), vy = row_val(y, scol);
		c = vx < vy ? -1 : vx > vy;
		if (!c) c = -strcmp(x->key, y->key);        /* stable tie-break: A..Z */
	}
	return sdesc ? -c : c;
}

static void line_push(int row, int target, int level)
{
	if (nlines == caplines) {
		caplines = caplines ? caplines * 2 : 512;
		lines = realloc(lines, sizeof(Line) * (size_t)caplines);
	}
	lines[nlines++] = (Line){ row, target, level };
}

/* Add the siblings starting at `first`, sorted, and the children of expanded ones. */
static void lines_add(int first, int level)
{
	const StatView *v = &stats.v[sview];
	int n = 0;
	for (int i = first; i >= 0; i = v->rows[i].next_sib) n++;
	if (!n) return;
	int *idx = malloc(sizeof(int) * (size_t)n);
	if (!idx) return;
	n = 0;
	for (int i = first; i >= 0; i = v->rows[i].next_sib) idx[n++] = i;
	qsort(idx, (size_t)n, sizeof(int), cmp_rows);
	for (int k = 0; k < n; k++) {
		const StatRow *r = &v->rows[idx[k]];
		line_push(idx[k], -1, level);
		if (!exp_has(r->id)) continue;
		if (r->first_child >= 0) lines_add(r->first_child, level + 1);
		else if (r->host >= 0)
			for (int t = 0; t < hosts[r->host].nt; t++)
				line_push(-1, hosts[r->host].t0 + t, level + 1);
	}
	free(idx);
}

/* Indexes of the k biggest parts, biggest first. Returns how many. */
static int top_parts(const StatPart *p, int n, int *out, int k)
{
	int m = 0;
	for (int i = 0; i < n; i++) {
		if (!p[i].bytes) continue;
		int j = m < k ? m++ : k;
		if (j == k && p[i].bytes <= p[out[k - 1]].bytes) continue;
		if (j == k) j = k - 1;
		while (j > 0 && p[out[j - 1]].bytes < p[i].bytes) { out[j] = out[j - 1]; j--; }
		out[j] = i;
	}
	return m;
}

static const char *pct(unsigned long long part, unsigned long long all)
{
	static char buf[4][8];
	static int k;
	char *o = buf[k++ & 3];
	unsigned p = all ? (unsigned)((part * 100 + all / 2) / all) : 0;
	if (p == 0 && part) snprintf(o, 8, "<1%%");
	else snprintf(o, 8, "%u%%", p);
	return o;
}

static void proto_cell(const StatRow *r, char *b, size_t n)
{
	int top[3], k = top_parts(r->lbl, r->nlbl, top, 3);
	size_t pos = 0;
	b[0] = '\0';
	for (int i = 0; i < k && pos < n; i++)
		pos += (size_t)snprintf(b + pos, n - pos, "%s%s %s", i ? "  " : "",
					r->lbl[top[i]].name, pct(r->lbl[top[i]].bytes, r->bin + r->bout));
}

static void prog_cell(const StatRow *r, char *b, size_t n)
{
	int top[3], k = top_parts(r->prg, r->nprg, top, 3);
	size_t pos = 0;
	b[0] = '\0';
	for (int i = 0; i < k && pos < n; i++)
		pos += (size_t)snprintf(b + pos, n - pos, "%s%s", i ? ", " : "", r->prg[top[i]].name);
}

/* full protocol split in the tooltip */
static void tip_split(const StatRow *r)
{
	char b[400];
	unsigned long long all = r->bin + r->bout;
	snprintf(b, sizeof b, "%.200s   %s total (in %s, out %s)", r->key, human(all), human(r->bin), human(r->bout));
	tip_line(b);
	tip_line("  by transport:");
	for (int t = 0; t < ST_NT; t++)
		if (r->tbytes[t]) {
			snprintf(b, sizeof b, "    %-6s %8s  %4s", stats_tname(t), human(r->tbytes[t]), pct(r->tbytes[t], all));
			tip_line(b);
		}
	tip_line("  by service:");
	int top[ST_MAX_LBL], k = top_parts(r->lbl, r->nlbl, top, ST_MAX_LBL);
	for (int i = 0; i < k; i++) {
		snprintf(b, sizeof b, "    %-12s %8s  %4s", r->lbl[top[i]].name, human(r->lbl[top[i]].bytes),
			 pct(r->lbl[top[i]].bytes, all));
		tip_line(b);
	}
}

static void tip_progs(const StatRow *r)
{
	char b[400];
	unsigned long long all = r->bin + r->bout;
	snprintf(b, sizeof b, "%.200s   programs", r->key);
	tip_line(b);
	int top[ST_MAX_PRG], k = top_parts(r->prg, r->nprg, top, ST_MAX_PRG);
	for (int i = 0; i < k; i++) {
		snprintf(b, sizeof b, "    %-16s %8s  %4s", r->prg[top[i]].name, human(r->prg[top[i]].bytes),
			 pct(r->prg[top[i]].bytes, all));
		tip_line(b);
	}
}

static void tri(float x, float y, int down, Color c)   /* small open/closed or sort marker */
{
	if (down) DrawTriangle((Vector2){ x, y }, (Vector2){ x + 5, y + 8 }, (Vector2){ x + 10, y }, c);
	else DrawTriangle((Vector2){ x, y - 1 }, (Vector2){ x, y + 9 }, (Vector2){ x + 8, y + 4 }, c);
}

static void tri_up(float x, float y, Color c)
{
	DrawTriangle((Vector2){ x, y + 8 }, (Vector2){ x + 10, y + 8 }, (Vector2){ x + 5, y }, c);
}

/* Column x positions for the current width. */
static void col_layout(int sw, int *x)
{
	int fixed = 0;
	for (int c = 1; c < COL_N; c++) fixed += col_w[c];
	int namew = sw - 28 - fixed;
	if (namew < 180) namew = 180;
	x[0] = 14;
	x[1] = x[0] + namew;
	for (int c = 2; c < COL_N; c++) x[c] = x[c - 1] + col_w[c - 1];
}

static void draw_row(const StatRow *r, int level, int y, const int *x, Color ink, Vector2 m, int hot)
{
	char b[300];
	int ind = x[0] + level * 20;
	int kids = r->first_child >= 0 || r->host >= 0;
	if (kids) tri((float)ind, (float)y + 4, exp_has(r->id), hot ? C_INK : C_SOFT);
	const char *name = r->key;
	if (r->host >= 0 && sview != SV_COUNTRY && sview != SV_CITY) {
		const Host *h = &hosts[r->host];
		if (!strcmp(h->cc, "-")) snprintf(b, sizeof b, "%.200s  (no location)", r->key);
		else snprintf(b, sizeof b, "%.200s  (%s%s%.60s)", r->key, h->cc,
			      strcmp(h->city, "-") ? " " : "", strcmp(h->city, "-") ? h->city : "");
		name = b;
	}
	char nm[300];
	snprintf(nm, sizeof nm, "%s", name);
	int maxw = x[1] - ind - 20;
	while (strlen(nm) > 4 && MeasureText(nm, 15) > maxw) {   /* cut long names with ".." */
		size_t l = strlen(nm);
		nm[l - 3] = '.'; nm[l - 2] = '.'; nm[l - 1] = '\0';
	}
	DrawText(nm, ind + 16, y, 15, ink);
	for (int c = COL_IPS; c <= COL_BIN; c++) {
		unsigned long long v = row_val(r, c);
		const char *s =
			c == COL_IPS   ? unit(v, "IP", "IPs") :
			c == COL_DOMS  ? (sview == SV_DOMAIN ? unit(v, "name", "names") : unit(v, "domain", "domains")) :
			c == COL_CONNS ? unit(v, "conn", "conns") :
			c <= COL_PIN   ? unit(v, "pkt", "pkts") : human(v);
		DrawText(s, x[c] + col_w[c] - 10 - MeasureText(s, 15), y, 15, ink);
	}
	proto_cell(r, b, sizeof b);
	DrawText(b, x[COL_PROTO] + 4, y, 14, C_SOFT);
	prog_cell(r, b, sizeof b);
	DrawText(b, x[COL_PROG] + 4, y, 14, C_SOFT);
	if (hot && m.x >= x[COL_PROTO] && m.x < x[COL_PROG]) tip_split(r);
	else if (hot && m.x >= x[COL_PROG]) tip_progs(r);
}

static void draw_stats(int sw, int sh, Vector2 m)
{
	const int rh = 22;
	int x[COL_N];
	col_layout(sw, x);

	/* view buttons */
	for (int v = 0; v < SV_N; v++)
		if (button((Rectangle){ 14 + v * 106.0f, TOPBAR + 8, 100, 30 }, view_title[v], sview == v)) {
			sview = v;
			sscroll = 0;
		}
	DrawText(TextFormat("%sbuilt in %.2f ms", scol == COL_BYTES ? "sorted by bytes in + out (click a header to change)   |   " : "",
			    stats.build_ms), 14 + SV_N * 106 + 10, TOPBAR + 15, 14, C_SOFT);

	/* header */
	int hy = TOPBAR + 48;
	DrawRectangle(0, hy, sw, 26, C_PANEL);
	for (int c = 0; c < COL_N; c++) {
		const char *t = (c == COL_DOMS && sview == SV_DOMAIN) ? "Names" : col_title[c];
		int tw = MeasureText(t, 15);
		int tx = (c >= COL_IPS && c <= COL_BIN) ? x[c] + col_w[c] - 10 - tw : x[c] + (c == 0 ? 16 : 4);
		int sortable = c <= COL_BIN;
		Rectangle hr = { (float)x[c], (float)hy, (float)(c + 1 < COL_N ? x[c + 1] - x[c] : sw - x[c]), 26 };
		int hot = sortable && CheckCollisionPointRec(m, hr);
		DrawText(t, tx, hy + 5, 15, hot ? C_HOME : C_INK);
		if (c == scol) {
			if (sdesc) tri((float)tx - 14, (float)hy + 9, 1, C_HOME);
			else tri_up((float)tx - 14, (float)hy + 8, C_HOME);
		}
		if (hot && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
			if (scol == c) sdesc = !sdesc;
			else { scol = c; sdesc = (c != COL_NAME); }
		}
	}

	/* rows */
	nlines = 0;
	lines_add(stats.v[sview].first_top, 0);
	int foot = sview == SV_DOMAIN ? 56 : 34;
	int top = hy + 30, bottom = sh - foot, visible = bottom - top;
	if (sgoto) {
		for (int i = 0; i < nlines; i++)
			if (lines[i].row >= 0 && stats.v[sview].rows[lines[i].row].id == sgoto) {
				sscroll = (float)(i * rh) - visible / 3.0f;
				break;
			}
		sgoto = 0;
	}
	float wh = GetMouseWheelMove();
	if (wh != 0) sscroll -= wh * rh * 3;
	float maxs = (float)(nlines * rh - visible);
	if (sscroll > maxs) sscroll = maxs;
	if (sscroll < 0) sscroll = 0;

	BeginScissorMode(0, top, sw, visible);
	int first = (int)(sscroll / rh);
	for (int i = first; i < nlines; i++) {
		int y = top + i * rh - (int)sscroll;
		if (y > bottom) break;
		Rectangle rr = { 0, (float)y - 3, (float)sw, (float)rh };
		int hot = m.y >= top && m.y < bottom && CheckCollisionPointRec(m, rr);
		if (hot) DrawRectangleRec(rr, Fade(C_LINE, 0.6f));
		else if (lines[i].level == 0 && (i & 1)) DrawRectangleRec(rr, Fade(C_PANEL, 0.5f));
		if (lines[i].row >= 0) {
			const StatRow *r = &stats.v[sview].rows[lines[i].row];
			draw_row(r, lines[i].level, y, x, lines[i].level ? C_SOFT : C_INK, m, hot);
			if (hot && IsMouseButtonPressed(MOUSE_BUTTON_LEFT) && m.x < x[COL_PROTO] &&
			    (r->first_child >= 0 || r->host >= 0))
				exp_set(r->id, !exp_has(r->id));
		} else {
			char b[300];
			target_text(&targets[lines[i].target], b, sizeof b);
			DrawText(b, x[0] + lines[i].level * 20 + 16, y, 14, C_SOFT);
		}
	}
	EndScissorMode();
	if (!nlines)
		DrawText(connected ? "No traffic in the selected range." : "Not connected to netobsd.",
			 20, top + 10, 16, C_SOFT);

	/* footer: total, each IP once */
	int fy = sh - foot;
	DrawRectangle(0, fy, sw, foot, C_PANEL);
	DrawLine(0, fy, sw, fy, C_LINE);
	if (sview == SV_DOMAIN) {
		DrawText("Rows can overlap (one IP, several domains). Total counts each IP once.",
			 x[0] + 16, fy + 6, 14, C_WARN);
		fy += 22;
	}
	draw_row(&stats.total, 0, fy + 8, x, C_HOME, m, CheckCollisionPointRec(m, (Rectangle){ 0, (float)fy, (float)sw, 34 }));
}

/* Top 5 countries and domains on the World tab.
 * draw_summary returns 1 and sets view and id when a line is clicked. */
static Rectangle summary_rect(int has_banner)
{
	return (Rectangle){ 12, TOPBAR + (has_banner ? 38.0f : 12.0f), 440, 30 + 5 * 20 + 8 };
}

static int top_rows(int v, int *out, int k)
{
	int saved_col = scol, saved_desc = sdesc, saved_view = sview;
	scol = COL_BYTES; sdesc = 1; sview = v;
	int n = 0;
	for (int i = stats.v[v].first_top; i >= 0; i = stats.v[v].rows[i].next_sib) n++;
	int *idx = malloc(sizeof(int) * (size_t)(n ? n : 1));
	int m = 0;
	if (idx) {
		for (int i = stats.v[v].first_top; i >= 0; i = stats.v[v].rows[i].next_sib) idx[m++] = i;
		qsort(idx, (size_t)m, sizeof(int), cmp_rows);
		if (m > k) m = k;
		memcpy(out, idx, sizeof(int) * (size_t)m);
		free(idx);
	}
	scol = saved_col; sdesc = saved_desc; sview = saved_view;
	return m;
}

static int draw_summary(Rectangle box, Vector2 m, int *view, uint64_t *id)
{
	DrawRectangleRounded(box, 0.06f, 6, Fade(C_PANEL, 0.92f));
	DrawRectangleRoundedLinesEx(box, 0.06f, 6, 1, C_LINE);
	int clicked = 0;
	static const int vs[2] = { SV_COUNTRY, SV_DOMAIN };
	static const char *title[2] = { "Top countries", "Top domains" };
	for (int c = 0; c < 2; c++) {
		float cx = box.x + 10 + c * box.width / 2;
		DrawText(title[c], (int)cx, (int)box.y + 8, 15, C_INK);
		int top[5], n = top_rows(vs[c], top, 5);
		for (int i = 0; i < n; i++) {
			const StatRow *r = &stats.v[vs[c]].rows[top[i]];
			float y = box.y + 32 + i * 20;
			Rectangle lr = { cx - 4, y - 2, box.width / 2 - 12, 20 };
			int hot = CheckCollisionPointRec(m, lr);
			if (hot) DrawRectangleRec(lr, C_LINE);
			char nm[40];
			snprintf(nm, sizeof nm, "%.22s", r->key);
			DrawText(nm, (int)cx, (int)y, 14, hot ? C_INK : C_SOFT);
			const char *b = human(r->bin + r->bout);
			DrawText(b, (int)(lr.x + lr.width - 6 - MeasureText(b, 14)), (int)y, 14, C_SOFT);
			if (hot && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) { *view = vs[c]; *id = r->id; clicked = 1; }
		}
	}
	return clicked;
}

/* ---------------------------------------------------------------- main */
int main(int argc, char **argv)
{
	if (argc > 1) snprintf(sock_path, sizeof sock_path, "%s", argv[1]);
	SetConfigFlags(FLAG_WINDOW_RESIZABLE | FLAG_MSAA_4X_HINT | FLAG_VSYNC_HINT);
	InitWindow(1280, 780, "Net-Observe");
	SetTargetFPS(60);
	font_load();

	int tab = 0;                       /* 0 world, 1 LAN, 2 stats */
	stats_init(&stats);
	if (!pinch_init())
		TraceLog(LOG_INFO, "pinch-to-zoom not available (needs X11 with XInput 2.4)");
	static const int ranges[] = { 60, 300, 900, 3600 };
	static const char *rnames[] = { "1m", "5m", "15m", "1h" };
	int ri = 3;
	double last_poll = -10, last_try = -10;
	char cmd[32];

	while (!WindowShouldClose()) {
		double now = GetTime();
		int sw = GetScreenWidth(), sh = GetScreenHeight();
		view = (Rectangle){ 0, TOPBAR, (float)(tab == 0 ? sw - SIDE_W : sw), (float)(sh - TOPBAR) };

		/* poll the service */
		if (now - last_poll > POLL_S && (connected || now - last_try > 2)) {
			last_poll = now;
			last_try = now;
			snprintf(cmd, sizeof cmd, "SNAP %d\n", ranges[ri]);
			char *b = request(cmd);
			if (b) { parse_snapshot(b); free(b); }
		}

		/* pan / zoom (world tab) */
		Vector2 m = GetMousePosition();
		float px, py, pf = pinch_poll(&px, &py);      /* touchpad pinch (ui/pinch.c) */
		if (tab == 0) {
			if (pf != 1.0f) zoom_at(px, py, pf);
			float vcx = view.x + view.width / 2, vcy = view.y + view.height / 2;
			if (IsKeyPressed(KEY_EQUAL) || IsKeyPressed(KEY_KP_ADD)) zoom_at(vcx, vcy, 1.5f);
			if (IsKeyPressed(KEY_MINUS) || IsKeyPressed(KEY_KP_SUBTRACT)) zoom_at(vcx, vcy, 1 / 1.5f);
			if (IsKeyPressed(KEY_ZERO) || IsKeyPressed(KEY_KP_0)) zoom_at(vcx, vcy, 0);
			if (zoom > 1) {
				float step = 400 * GetFrameTime();
				if (IsKeyDown(KEY_LEFT)) panx += step;
				if (IsKeyDown(KEY_RIGHT)) panx -= step;
				if (IsKeyDown(KEY_UP)) pany += step;
				if (IsKeyDown(KEY_DOWN)) pany -= step;
			}
		}
		int on_zbtn = 0;
		for (int i = 0; i < 3; i++) on_zbtn |= CheckCollisionPointRec(m, zoom_btn(i));
		if (tab == 0 && CheckCollisionPointRec(m, view) && !on_zbtn) {
			/* A mouse wheel click is 1.0; a touchpad two-finger scroll sends many
			 * small steps. Zoom in proportion so both feel right. */
			float wh = GetMouseWheelMove();
			if (wh != 0) zoom_at(m.x, m.y, powf(1.25f, wh));
			if (IsMouseButtonDown(MOUSE_BUTTON_LEFT)) {
				Vector2 d = GetMouseDelta();
				panx += d.x; pany += d.y;
			}
			if (zoom == 1) { panx = 0; pany = 0; }
		}

		BeginDrawing();
		ClearBackground(C_BG);
		ntip = 0;

		if (tab == 0) {
			Rectangle sbox = summary_rect(!has_home && connected);
			int in_sbox = stats.total.n_ips > 0 && CheckCollisionPointRec(m, sbox);
			/* coastlines */
			for (int l = 0; l < COAST_NLINES; l++) {
				int s = coast_lines[l][0], n = coast_lines[l][1];
				Vector2 prev = proj(coast_pts[s * 2 + 1], coast_pts[s * 2]);
				for (int k = 1; k < n; k++) {
					Vector2 q = proj(coast_pts[(s + k) * 2 + 1], coast_pts[(s + k) * 2]);
					DrawLineV(prev, q, C_LINE);
					prev = q;
				}
			}
			Vector2 hp = proj(home_lat, home_lon);
			/* arrows */
			for (int i = 0; i < 512; i++) {
				if (!arrows[i].active) continue;
				if (has_home && !arrows[i].lan)
					draw_arrow(hp, proj(arrows[i].lat, arrows[i].lon), &arrows[i]);
				else if (GetTime() - arrows[i].t0 > ARROW_S && !(arrows[i].lan && tab == 1))
					arrows[i].active = 0;   /* expire arrows this view can't draw */
			}
			/* clusters */
			int hover = -1;
			float best = 1e9f;
			for (int c = 0; c < nclusters; c++) {
				Vector2 p = proj(clusters[c].lat, clusters[c].lon);
				float r = dot_r(clusters[c].bytes, clusters[c].n);
				DrawCircleV(p, r, Fade(C_DOT, 0.85f));
				if (clusters[c].n > 1)
					DrawText(unit((unsigned long long)clusters[c].n, "IP", "IPs"), (int)(p.x + r + 2), (int)(p.y - 7), 14, C_INK);
				float d = Vector2Distance_(p, m);
				if (d < r + 5 && d < best) { best = d; hover = c; }
			}
			if (in_sbox) hover = -1;
			if (has_home) {
				DrawCircleV(hp, 8, C_HOME);
				DrawCircleLinesV(hp, 13, C_HOME);
				DrawText("home laptop", (int)hp.x + 16, (int)hp.y - 8, 16, C_HOME);
			}
			if (hover >= 0) {
				int shown = 0;
				for (int i = 0; i < nhosts && ntip < MAX_TIP; i++)
					if (hosts[i].cluster == hover) {
						if (shown++ && ntip < MAX_TIP) tip_line(" ");
						tip_host(&hosts[i]);
					}
				if (ntip >= MAX_TIP) tip_line("... more (zoom in or pick a shorter range)");
			}

			/* side panel: hosts with no location */
			Rectangle sp = { (float)(sw - SIDE_W), TOPBAR, SIDE_W, (float)(sh - TOPBAR) };
			DrawRectangleRec(sp, C_PANEL);
			int nun = 0;
			for (int i = 0; i < nhosts; i++) nun += !hosts[i].has_loc;
			DrawText(TextFormat("No location (%s)", unit((unsigned long long)nun, "IP", "IPs")), (int)sp.x + 12, TOPBAR + 10, 18, C_INK);
			DrawText("LAN, private, or not in the DB", (int)sp.x + 12, TOPBAR + 32, 13, C_SOFT);
			int y = TOPBAR + 56;
			for (int i = 0; i < nhosts && y < sh - 20; i++) {
				Host *h = &hosts[i];
				if (h->has_loc) continue;
				Rectangle row = { sp.x + 6, (float)y - 2, SIDE_W - 12, 20 };
				int hot = CheckCollisionPointRec(m, row);
				if (hot) { DrawRectangleRec(row, C_LINE); tip_host(h); }
				const char *nm = strcmp(h->names, "-") ? h->names : "";
				DrawText(TextFormat("%.24s %.14s", h->ip, nm), (int)sp.x + 12, y, 14, hot ? C_INK : C_SOFT);
				DrawText(human(h->bytes), sw - 12 - MeasureText(human(h->bytes), 14), y, 14, C_SOFT);
				y += 20;
			}
			/* DB-IP Lite is CC BY 4.0: credit shown wherever its data is shown */
			{
				const char *credit = "IP geolocation by DB-IP.com (CC BY 4.0)";
				DrawText(credit, (int)(view.x + view.width) - MeasureText(credit, 13) - 10,
					 (int)(view.y + view.height) - 20, 13, C_SOFT);
			}
			/* zoom buttons (for touchpads without pinch) */
			static const char *zl[3] = { "+", "-", "Reset" };
			for (int i = 0; i < 3; i++)
				if (button(zoom_btn(i), zl[i], 0)) {
					float vcx = view.x + view.width / 2, vcy = view.y + view.height / 2;
					zoom_at(vcx, vcy, i == 0 ? 1.5f : i == 1 ? 1 / 1.5f : 0);
				}
			DrawText(TextFormat("zoom %.1fx   (pinch, scroll, + / - keys, drag to move)", zoom),
				 (int)view.x + 12 + 3 * 40 + 36, (int)(view.y + view.height - 36), 14, C_SOFT);
			if (stats.total.n_ips > 0) {
				int gv; uint64_t gid;
				if (draw_summary(sbox, m, &gv, &gid)) {
					tab = 2; sview = gv; scol = COL_BYTES; sdesc = 1;
					exp_set(gid, 1);
					sgoto = gid;
				}
			}
			if (!has_home && connected) {
				const char *msg = "Home not set: add home.lat / home.lon to config.yaml and restart netobsd";
				DrawRectangle(0, TOPBAR, (int)view.width, 26, Fade(C_WARN, 0.9f));
				DrawText(msg, 12, TOPBAR + 5, 16, C_BG);
			}
		} else if (tab == 2) {
			for (int i = 0; i < 512; i++)          /* no arrows here: let them expire */
				if (arrows[i].active && now - arrows[i].t0 > ARROW_S) arrows[i].active = 0;
			draw_stats(sw, sh, m);
		} else {
			/* LAN tab */
			Vector2 c = { view.x + view.width / 2, view.y + view.height / 2 };
			int hover = -1;
			for (int i = 0; i < nlan; i++) {
				Vector2 p = lan_pos(i);
				DrawLineEx(c, p, 1, C_LINE);
			}
			for (int i = 0; i < 512; i++) {
				if (!arrows[i].active) continue;
				if (!arrows[i].lan) {          /* world arrow: can't draw here, let it expire */
					if (GetTime() - arrows[i].t0 > ARROW_S) arrows[i].active = 0;
					continue;
				}
				int k = -1;
				for (int j = 0; j < nlan; j++) if (!strcmp(lan[j].ip, arrows[i].ip)) { k = j; break; }
				if (k >= 0) draw_arrow(c, lan_pos(k), &arrows[i]);
				else if (GetTime() - arrows[i].t0 > ARROW_S) arrows[i].active = 0;
			}
			for (int i = 0; i < nlan; i++) {
				Vector2 p = lan_pos(i);
				Host *h = host_by_ip(lan[i].ip);
				DrawCircleV(p, 12, h ? C_DOT : C_LINE);
				if (lan[i].gw) {                 /* default gateway: ring + tag above */
					DrawRing(p, 15, 18, 0, 360, 32, C_GW);
					const char *tag = "DEFAULT GATEWAY";
					int tw = MeasureText(tag, 13);
					Rectangle r = { p.x - tw / 2.0f - 7, p.y - 44, tw + 14.0f, 20 };
					DrawRectangleRounded(r, 0.5f, 6, C_GW);
					DrawText(tag, (int)(r.x + 7), (int)r.y + 4, 13, C_BG);
				}
				DrawText(lan[i].ip, (int)p.x - MeasureText(lan[i].ip, 16) / 2, (int)p.y + 16, 16, C_INK);
				DrawText(lan[i].mac, (int)p.x - MeasureText(lan[i].mac, 13) / 2, (int)p.y + 34, 13, C_SOFT);
				if (Vector2Distance_(p, m) < 16) hover = i;
			}
			DrawCircleV(c, 14, C_HOME);
			DrawText("home laptop", (int)c.x - MeasureText("home laptop", 16) / 2, (int)c.y + 20, 16, C_HOME);
			if (!nlan) DrawText("No LAN neighbours known yet. Press Refresh after some local traffic.",
					    (int)view.x + 20, (int)view.y + 20, 16, C_SOFT);
			if (hover >= 0) {
				Host *h = host_by_ip(lan[hover].ip);
				char b[160];
				snprintf(b, sizeof b, "%s  %s  (%s)", lan[hover].ip, lan[hover].mac, lan[hover].dev);
				tip_line(b);
				if (lan[hover].gw) tip_line("  default gateway (your router to the internet)");
				if (h) tip_host(h);
				else tip_line("  no traffic with this device in the selected range");
			}
		}

		/* top bar */
		DrawRectangle(0, 0, sw, TOPBAR, C_PANEL);
		DrawText("Net-Observe", 14, 12, 22, C_INK);
		if (button((Rectangle){ 170, 8, 80, 30 }, "World", tab == 0)) tab = 0;
		if (button((Rectangle){ 256, 8, 70, 30 }, "LAN", tab == 1)) {
			tab = 1;
			char *b = request("LAN\n");
			if (b) { parse_lan(b); free(b); }
		}
		if (button((Rectangle){ 332, 8, 74, 30 }, "Stats", tab == 2)) tab = 2;
		for (int i = 0; i < 4; i++)
			if (button((Rectangle){ 430 + i * 56.0f, 8, 50, 30 }, rnames[i], ri == i)) ri = i;
		if (tab == 1 && button((Rectangle){ 666, 8, 90, 30 }, "Refresh", 0)) {
			char *b = request("LAN\n");
			if (b) { parse_lan(b); free(b); }
		}
		const char *st = connected
			? TextFormat("%s  |  %s  |  %s  |  %s  |  %d FPS",
				     unit((unsigned long long)nhosts, "host", "hosts"), unit(owners, "owner", "owners"),
				     unit(ev_dns, "DNS answer", "DNS answers"), unit(ev_tls, "TLS name", "TLS names"), GetFPS())
			: "not connected";
		DrawText(st, sw - MeasureText(st, 15) - 14, 15, 15, connected ? C_SOFT : C_WARN);
		if (arrows_more > 0 && now < more_until)
			DrawText(TextFormat("+%s more", unit((unsigned long long)arrows_more, "arrow", "arrows")), 780, 15, 15, C_WARN);

		if (!connected) {
			const char *l1 = TextFormat("Cannot reach netobsd at %s (%s)", sock_path, conn_err);
			const char *l2 = "Is it running?   systemctl status net-observe   (or, from the source folder: ./net-observe)";
			const char *l3 = "Are you in group netobserve?   newgrp netobserve, then ./build/netobs-ui";
			int y = sh / 2 - 40;
			DrawRectangle(0, y - 16, sw, 100, Fade(C_PANEL, 0.95f));
			DrawText(l1, 30, y, 18, C_WARN);
			DrawText(l2, 30, y + 28, 16, C_INK);
			DrawText(l3, 30, y + 52, 16, C_INK);
		}
		draw_tip(m);
		EndDrawing();
	}
	pinch_close();
	stats_free(&stats);
	free(lines);
	if (ui_font_ok) UnloadFont(ui_font);
	CloseWindow();
	if (sock >= 0) close(sock);
	return 0;
}
