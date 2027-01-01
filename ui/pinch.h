// SPDX-License-Identifier: GPL-2.0-only
/* Touchpad pinch-to-zoom (X11 XInput 2.4). See pinch.c. */
#ifndef NETOBS_UI_PINCH_H
#define NETOBS_UI_PINCH_H
/* Find this process's X window and ask for pinch events on it.
 * Call after InitWindow. Returns 1 if pinch will work. */
int   pinch_init(void);
/* Zoom factor pinched since the last call (1 = none) and where the fingers are,
 * in window pixels. */
float pinch_poll(float *x, float *y);
void  pinch_close(void);
#endif
