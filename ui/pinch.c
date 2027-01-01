// SPDX-License-Identifier: GPL-2.0-only
/* Touchpad pinch-to-zoom for the map.
 * raylib (GLFW) gets no touchpad gestures on Linux. X11 has them since XInput
 * 2.4 (XWayland 23.1+ passes them on from KDE/GNOME Wayland). We open our own
 * X connection and ask for pinch events on raylib's window. This file keeps
 * the X11 headers away from raylib.h: both define Font, Color, etc.
 * If anything is missing (no X11, old XInput, raylib on native Wayland), it
 * quietly turns itself off and the rest of the UI works as before. */
#include "pinch.h"

#include <X11/Xlib.h>
#include <X11/Xatom.h>
#include <X11/extensions/XInput2.h>
#include <string.h>
#include <unistd.h>

static Display *dpy;
static int xi_op;
static int x_error;
static double last_scale = 1.0;   /* cumulative scale inside the current pinch */
static double acc = 1.0;          /* scale gathered since the last pinch_poll */
static float at_x, at_y;

static int on_error(Display *d, XErrorEvent *e)
{
	(void)d; (void)e;
	x_error = 1;
	return 0;
}

/* raylib's GetWindowHandle() gives its GLFW pointer on Linux, not the X window
 * id, so find our window: the one whose _NET_WM_PID is this process. */
static Window find_own_window(Window w, Atom pid_atom, int depth)
{
	Atom type;
	int fmt;
	unsigned long n, left;
	unsigned char *data = NULL;
	if (XGetWindowProperty(dpy, w, pid_atom, 0, 1, False, XA_CARDINAL, &type, &fmt, &n, &left,
			       &data) == Success && data) {
		unsigned long pid = n ? *(unsigned long *)data : 0;
		XFree(data);
		if (n && pid == (unsigned long)getpid()) return w;
	}
	if (depth >= 3) return 0;
	Window root, parent, *kids = NULL;
	unsigned nk = 0;
	if (!XQueryTree(dpy, w, &root, &parent, &kids, &nk)) return 0;
	Window found = 0;
	for (unsigned i = 0; i < nk && !found; i++) found = find_own_window(kids[i], pid_atom, depth + 1);
	if (kids) XFree(kids);
	return found;
}

int pinch_init(void)
{
	dpy = XOpenDisplay(NULL);
	if (!dpy) return 0;
	Window window = find_own_window(DefaultRootWindow(dpy), XInternAtom(dpy, "_NET_WM_PID", False), 0);
	if (!window) goto off;
	int ev, err, major = 2, minor = 4;
	if (!XQueryExtension(dpy, "XInputExtension", &xi_op, &ev, &err) ||
	    XIQueryVersion(dpy, &major, &minor) != Success ||
	    major < 2 || (major == 2 && minor < 4))
		goto off;

	unsigned char mask[XIMaskLen(XI_LASTEVENT)];
	memset(mask, 0, sizeof mask);
	XISetMask(mask, XI_GesturePinchBegin);
	XISetMask(mask, XI_GesturePinchUpdate);
	XISetMask(mask, XI_GesturePinchEnd);
	XIEventMask em = { .deviceid = XIAllMasterDevices, .mask_len = sizeof mask, .mask = mask };

	int (*old)(Display *, XErrorEvent *) = XSetErrorHandler(on_error);
	x_error = 0;
	XISelectEvents(dpy, (Window)window, &em, 1);
	XSync(dpy, False);
	XSetErrorHandler(old);
	if (x_error) goto off;                   /* not an X window, or already taken */
	return 1;
off:
	XCloseDisplay(dpy);
	dpy = NULL;
	return 0;
}

float pinch_poll(float *x, float *y)
{
	if (!dpy) return 1.0f;
	while (XPending(dpy)) {
		XEvent e;
		XNextEvent(dpy, &e);
		XGenericEventCookie *c = &e.xcookie;
		if (c->type != GenericEvent || c->extension != xi_op || !XGetEventData(dpy, c))
			continue;
		const XIGesturePinchEvent *g = c->data;
		switch (c->evtype) {
		case XI_GesturePinchBegin:
			last_scale = 1.0;
			break;
		case XI_GesturePinchUpdate:
			if (g->scale > 0 && last_scale > 0) acc *= g->scale / last_scale;
			last_scale = g->scale;
			at_x = (float)g->event_x;
			at_y = (float)g->event_y;
			break;
		case XI_GesturePinchEnd:
			last_scale = 1.0;
			break;
		}
		XFreeEventData(dpy, c);
	}
	float r = (float)acc;
	acc = 1.0;
	if (x) *x = at_x;
	if (y) *y = at_y;
	return r;
}

void pinch_close(void)
{
	if (dpy) XCloseDisplay(dpy);
	dpy = NULL;
}
