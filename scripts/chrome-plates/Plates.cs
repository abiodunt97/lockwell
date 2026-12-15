using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.Runtime.InteropServices;

// Chrome plates for Lockwell, from tonal profiles sampled off the user's padlock
// (Desktop/lockwellimg2.png): the shackle's cross-section, the body's face and its
// bottom bevel. Deterministic: the same seed gives the same files.
//
// Polished silver: broad studio lights on the body, tighter reflections on the shackle
// and bevels. Keep the deepest tones on the rims, away from the labels.
// Edges are fine: a 1 px hairline outline and a 1 px lit inner edge (both drawn at 2x),
// and the padlock's chamfer kept at a smaller size.
public static class Plates {
    public struct Stop { public double P; public double R, G, B; public Stop(double p, string hex) { P = p; R = Convert.ToInt32(hex.Substring(0, 2), 16); G = Convert.ToInt32(hex.Substring(2, 2), 16); B = Convert.ToInt32(hex.Substring(4, 2), 16); } }
    static Stop S(double p, string hex) { return new Stop(p, hex); }
    static double[] At(Stop[] stops, double t) {
        if (t <= stops[0].P) return new[] { stops[0].R, stops[0].G, stops[0].B };
        for (int i = 1; i < stops.Length; i++) if (t <= stops[i].P) {
            double f = (t - stops[i - 1].P) / Math.Max(1e-9, stops[i].P - stops[i - 1].P);
            // Smoothstep between stops, so no stop shows as a crease.
            f = f * f * (3 - 2 * f);
            return new[] { stops[i - 1].R + (stops[i].R - stops[i - 1].R) * f, stops[i - 1].G + (stops[i].G - stops[i - 1].G) * f, stops[i - 1].B + (stops[i].B - stops[i - 1].B) * f };
        }
        var l = stops[stops.Length - 1]; return new[] { l.R, l.G, l.B };
    }
    static byte C(double v) { return (byte)Math.Max(0, Math.Min(255, Math.Round(v))); }
    static void Save(byte[] px, int w, int h, string path) {
        using (var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb)) {
            var d = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
            Marshal.Copy(px, 0, d.Scan0, px.Length); bmp.UnlockBits(d); bmp.Save(path, ImageFormat.Png);
        }
    }
    static void Put(byte[] px, int w, int x, int y, double[] c, double a = 255) {
        int i = (y * w + x) * 4; px[i] = C(c[2]); px[i + 1] = C(c[1]); px[i + 2] = C(c[0]); px[i + 3] = C(a);
    }
    static double[] Mix(double[] a, double[] b, double f) { return new[] { a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f, a[2] + (b[2] - a[2]) * f }; }
    static double Lum(double[] c) { return 0.299 * c[0] + 0.587 * c[1] + 0.114 * c[2]; }
    static double[] Floor(double[] c, double[] min) { return Lum(c) < Lum(min) ? min : c; }
    // A softbox reflection: a feathered band centred on `centre`, `width` wide at 1/e.
    static double Soft(double t, double centre, double width) { return Math.Exp(-Math.Pow((t - centre) / width, 2)); }

    static readonly Stop[] FaceDiag = {
        S(0, "e5eaef"), S(.21, "f1f4f7"), S(.47, "d9e0e7"), S(.64, "e4e9ee"),
        S(.83, "c8d1da"), S(1, "dfe6eb")
    };
    // A cylindrical cross-section with narrow edge returns and a broad light on the left.
    static readonly Stop[] Shackle = {
        S(0, "778391"), S(.009, "edf2f6"), S(.023, "afb9c4"), S(.069, "c6cfd8"),
        S(.20, "f5f8fb"), S(.28, "ffffff"), S(.46, "e6ebf0"), S(.77, "bec8d3"),
        S(.90, "d9e1e8"), S(.956, "f7faff"), S(.98, "adb8c3"), S(1, "788592")
    };
    static readonly Stop[] FaceV = {
        S(0, "fcfdff"), S(.10, "e4eaf0"), S(.33, "d6dfe8"), S(.60, "bdc8d4"),
        S(.84, "dce5ed"), S(1, "eff5fa")
    };
    static readonly Stop[] Lip = {
        S(0, "f5f8fc"), S(.13, "ffffff"), S(.38, "aab6c3"), S(.58, "697786"),
        S(.76, "b9c4cd"), S(1, "414c58")
    };

    // A strip light reflected in both the face and the bevel of a bar.
    static double BarLight(double x, double y) {
        double t = x + .084 * y;
        return .87 * Soft(t, .23, .15) + .75 * Soft(t, .68, .095)
             + .44 * Soft(t, .799, .022) + .32 * Soft(t, 1.04, .07);
    }

    public static void Ground(string path, int w, int h, int seed) {
        var rnd = new Random(seed); var px = new byte[w * h * 4];
        double dx = .80, dy = .68;
        double max = (w - 1) * dx + (h - 1) * dy;
        var white = new[] { 255.0, 255, 255 }; var shade = new[] { 138.0, 151, 166 }; var min = new[] { 200.0, 207, 214 };
        for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) {
            double t = (x * dx + y * dy) / max;
            var c = At(FaceDiag, t);
            // The reflections bow a little, as on a gently curved face, so they read as light
            // on metal rather than stripes on a screen.
            double tb = t + .029 * Math.Sin(Math.PI * x / (w - 1));
            double dark = .18 * Soft(tb, .17, .045) + .22 * Soft(tb, .465, .055)
                        + .12 * Soft(tb, .79, .076);
            c = Mix(c, shade, dark);
            double light = .93 * Soft(tb, .31, .079) + .77 * Soft(tb, .61, .061)
                         + .38 * Soft(tb, .689, .016) + .58 * Soft(tb, .94, .054);
            c = Mix(c, white, light);
            c = Floor(c, min);
            // Fine noise, only to keep the WebP from banding.
            double n = (rnd.NextDouble() - 0.5) * 2.2;
            Put(px, w, x, y, new[] { c[0] + n, c[1] + n, c[2] + n });
        }
        Save(px, w, h, path);
    }

    public static void Pillar(string path, int w, int h, int seed) {
        var rnd = new Random(seed); var px = new byte[w * h * 4];
        var white = new[] { 255.0, 255, 255 };
        for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) {
            double u = x / (double)(w - 1), v = y / (double)(h - 1);
            var c = At(Shackle, u);
            // The second light narrows as it curves away from the viewer.
            c = Mix(c, white, .50 * Soft(u + .085 * v, .72, .08 - .032 * v));
            double falloff = 1.015 - .058 * v;
            double n = (rnd.NextDouble() - 0.5) * 1.4;
            Put(px, w, x, y, new[] { c[0] * falloff + n, c[1] * falloff + n, c[2] * falloff + n });
        }
        Save(px, w, h, path);
    }

    public static void BarFace(string path, int w, int h, int seed) {
        var rnd = new Random(seed); var px = new byte[w * h * 4];
        var white = new[] { 255.0, 255, 255 };
        for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) {
            double u = x / (double)(w - 1), v = y / (double)(h - 1);
            var c = Mix(At(FaceV, v), white, BarLight(u, v));
            double n = (rnd.NextDouble() - 0.5) * 1.4;
            Put(px, w, x, y, new[] { c[0] + n, c[1] + n, c[2] + n });
        }
        Save(px, w, h, path);
    }

    public static void LipPlate(string path, int w, int h, bool flip) {
        var px = new byte[w * h * 4];
        for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) {
            double t = y / (double)(h - 1); if (flip) t = 1 - t;
            var c = At(Lip, t);
            double fx = x / (double)(w - 1);
            c = Mix(c, new[] { 255.0, 255, 255 }, .58 * BarLight(fx, flip ? 0 : 1) * Math.Sin(Math.PI * t));
            Put(px, w, x, y, c);
        }
        Save(px, w, h, path);
    }

    static GraphicsPath Chamfer(float x, float y, float w, float h, float k) {
        var p = new GraphicsPath();
        p.AddPolygon(new[] { new PointF(x + k, y), new PointF(x + w - k, y), new PointF(x + w, y + k), new PointF(x + w, y + h - k), new PointF(x + w - k, y + h), new PointF(x + k, y + h), new PointF(x, y + h - k), new PointF(x, y + k) });
        return p;
    }
    static Color Hex(string hex, int a = 255) { return Color.FromArgb(a, Convert.ToInt32(hex.Substring(0, 2), 16), Convert.ToInt32(hex.Substring(2, 2), 16), Convert.ToInt32(hex.Substring(4, 2), 16)); }
    static Bitmap Vertical(int w, int h, Stop[] stops) {
        var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb);
        var px = new byte[w * h * 4];
        for (int y = 0; y < h; y++) { var c = At(stops, y / (double)(h - 1)); for (int x = 0; x < w; x++) Put(px, w, x, y, c); }
        var d = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
        Marshal.Copy(px, 0, d.Scan0, px.Length); bmp.UnlockBits(d); return bmp;
    }

    // A chrome key: the padlock's face shading softly to its bottom bevel, with the
    // padlock's chamfered corners, a hairline outline and a lit inner top edge. A pressed key
    // sits lower, with a soft shade under its top edge. 9-slice: corners are 14 px.
    public static void Key(string path, Stop[] face, Color outline, Color lit, bool pressed, bool focus = false) {
        int w = 120, h = 80; float k = 8f;
        using (var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb))
        using (var g = Graphics.FromImage(bmp))
        using (var fill = Vertical(w, h, face))
        using (var tex = new TextureBrush(fill))
        using (var shape = Chamfer(1f, 1f, w - 2f, h - 2f, k)) {
            g.SmoothingMode = SmoothingMode.AntiAlias; g.Clear(Color.Transparent);
            g.FillPath(tex, shape);
            g.SetClip(shape);
            if (pressed) {
                for (int i = 0; i < 7; i++) using (var shade = new Pen(Color.FromArgb((int)(70 * Math.Pow(1 - i / 7.0, 2)), 10, 16, 22), 1f)) g.DrawLine(shade, 0, 2.5f + i, w, 2.5f + i);
            } else {
                // Carry the light round the chamfer and down the sides. The short
                // returns stay inside the fixed corners when the key stretches.
                using (var edge = new Pen(lit, 2f))
                using (var rim = Chamfer(3f, 3f, w - 6f, h - 8f, k - 1f))
                using (var shade = new Pen(Color.FromArgb(70, 20, 31, 42), 2f)) {
                    g.DrawPath(edge, rim);
                    g.DrawLine(shade, w - 5f, k + 2, w - 5f, h - k - 4);
                }
            }
            g.ResetClip();
            using (var pen = new Pen(outline, 2f)) { pen.LineJoin = LineJoin.Miter; g.DrawPath(pen, shape); }
            if (focus) FocusEdge(g, w, h, k, 3.5f);
            bmp.Save(path, ImageFormat.Png);
        }
    }

    // Keyboard focus: a blue lit edge just inside the outline, following the chamfer, with a
    // soft inner glow.
    static void FocusEdge(Graphics g, int w, int h, float k, float inset) {
        for (int i = 3; i >= 1; i--)
            using (var glow = new Pen(Color.FromArgb(26 * (4 - i), 26, 140, 255), 1.5f + i * 1.5f))
            using (var path = Chamfer(inset + i, inset + i, w - 2 * (inset + i), h - 2 * (inset + i), Math.Max(1f, k - inset - i))) { glow.LineJoin = LineJoin.Miter; g.DrawPath(glow, path); }
        using (var edge = new Pen(Hex("0a5fb8"), 3f))
        using (var path = Chamfer(inset, inset, w - 2 * inset, h - 2 * inset, Math.Max(1f, k - inset * 0.6f))) { edge.LineJoin = LineJoin.Miter; g.DrawPath(edge, path); }
    }

    // A slot cut into the metal: a soft shade under the top edge, the floor, a hairline
    // outline, and a lit lip under it. 9-slice: corners are 12 px.
    public static void Slot(string path, Stop[] floor, Color outline, int wallAlpha, bool focus = false) {
        int w = 80, h = 80; float k = 7f;
        using (var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb))
        using (var g = Graphics.FromImage(bmp))
        using (var fill = Vertical(w, h, floor))
        using (var tex = new TextureBrush(fill))
        using (var lipShape = Chamfer(1f, 2.5f, w - 2f, h - 3f, k))
        using (var shape = Chamfer(1f, 1f, w - 2f, h - 3f, k)) {
            g.SmoothingMode = SmoothingMode.AntiAlias; g.Clear(Color.Transparent);
            using (var lip = new Pen(Color.FromArgb(205, 255, 255, 255), 2f)) g.DrawPath(lip, lipShape);
            g.FillPath(tex, shape);
            g.SetClip(shape);
            for (int i = 0; i < 8; i++) using (var wall = new Pen(Color.FromArgb((int)(wallAlpha * Math.Pow(1 - i / 8.0, 2)), 20, 26, 32), 1f)) g.DrawLine(wall, 0, 2f + i, w, 2f + i);
            g.ResetClip();
            using (var pen = new Pen(outline, 2f)) { pen.LineJoin = LineJoin.Miter; g.DrawPath(pen, shape); }
            if (focus) FocusEdge(g, w, h - 2, k, 3f);
            bmp.Save(path, ImageFormat.Png);
        }
    }

    // An engraved groove around a group: a fine dark cut with a lit lip under it, chamfered
    // corners, open in the middle. 9-slice: corners are 10 px.
    public static void Groove(string path) {
        int w = 40, h = 40; float k = 6f;
        using (var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb))
        using (var g = Graphics.FromImage(bmp))
        using (var lipShape = Chamfer(2f, 2.8f, w - 4f, h - 4f, k))
        using (var cut = Chamfer(2f, 1.6f, w - 4f, h - 4f, k)) {
            g.SmoothingMode = SmoothingMode.AntiAlias; g.Clear(Color.Transparent);
            using (var lip = new Pen(Color.FromArgb(210, 255, 255, 255), 1.6f)) { lip.LineJoin = LineJoin.Miter; g.DrawPath(lip, lipShape); }
            using (var dark = new Pen(Color.FromArgb(92, 30, 40, 52), 1.6f)) { dark.LineJoin = LineJoin.Miter; g.DrawPath(dark, cut); }
            bmp.Save(path, ImageFormat.Png);
        }
    }

    // A choice: a round slot, with a raised silver pip when it's chosen. Never blue glass,
    // so it can't be mistaken for a lamp. 40x40, used whole.
    public static void Radio(string path, bool on) {
        int s = 40;
        using (var bmp = new Bitmap(s, s, PixelFormat.Format32bppArgb))
        using (var g = Graphics.FromImage(bmp)) {
            g.SmoothingMode = SmoothingMode.AntiAlias; g.Clear(Color.Transparent);
            using (var lip = new Pen(Color.FromArgb(205, 255, 255, 255), 2f)) g.DrawEllipse(lip, 2f, 3.2f, s - 4f, s - 4.6f);
            using (var floor = new LinearGradientBrush(new RectangleF(2, 2, s - 4, s - 4), Hex("d9dee3"), Hex("fbfcfc"), LinearGradientMode.Vertical)) g.FillEllipse(floor, 2f, 2f, s - 4f, s - 4f);
            using (var wall = new Pen(Color.FromArgb(60, 20, 26, 32), 3f)) g.DrawArc(wall, 4.5f, 4.5f, s - 9f, s - 9f, 200, 140);
            using (var pen = new Pen(Hex("5f6973"), 2f)) g.DrawEllipse(pen, 2f, 2f, s - 4f, s - 4f);
            if (on) {
                float r = 9f, c = s / 2f;
                using (var shadow = new SolidBrush(Color.FromArgb(60, 10, 16, 22))) g.FillEllipse(shadow, c - r + 0.3f, c - r + 1.4f, 2 * r, 2 * r);
                using (var dome = new LinearGradientBrush(new RectangleF(c - r, c - r, 2 * r, 2 * r), Hex("ffffff"), Hex("aab2ba"), 70f)) g.FillEllipse(dome, c - r, c - r, 2 * r, 2 * r);
                using (var hi = new SolidBrush(Color.FromArgb(200, 255, 255, 255))) g.FillEllipse(hi, c - r * 0.55f, c - r * 0.7f, r * 0.8f, r * 0.5f);
                using (var rim = new Pen(Hex("3b444d"), 2f)) g.DrawEllipse(rim, c - r, c - r, 2 * r, 2 * r);
            }
            bmp.Save(path, ImageFormat.Png);
        }
    }

    // LOCKWELL engraved: a dark upper wall, the cut floor and a lit lower lip.
    public static void Wordmark(string path, string fontFile, float size, float tracking) {
        var fonts = new PrivateFontCollection(); fonts.AddFontFile(fontFile);
        var family = fonts.Families[0];
        string text = "LOCKWELL";
        using (var font = new Font(family, size, FontStyle.Bold, GraphicsUnit.Pixel))
        using (var probe = new Bitmap(10, 10))
        using (var pg = Graphics.FromImage(probe)) {
            pg.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
            var fmt = StringFormat.GenericTypographic;
            var widths = new List<float>(); float total = 0;
            foreach (char ch in text) { float cw = pg.MeasureString(ch.ToString(), font, 1000, fmt).Width; widths.Add(cw); total += cw + tracking; }
            total -= tracking;
            int w = (int)Math.Ceiling(total) + 8, h = (int)Math.Ceiling(size * 1.25) + 6;
            using (var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb))
            using (var g = Graphics.FromImage(bmp)) {
                g.Clear(Color.Transparent); g.SmoothingMode = SmoothingMode.AntiAlias; g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
                Action<float, Brush> draw = (dy, brush) => { float x = 4; for (int i = 0; i < text.Length; i++) { g.DrawString(text[i].ToString(), font, brush, x, 3 + dy, fmt); x += widths[i] + tracking; } };
                using (var lip = new SolidBrush(Color.FromArgb(220, 255, 255, 255))) draw(1.5f, lip);
                using (var wall = new SolidBrush(Color.FromArgb(110, 12, 16, 20))) draw(-1f, wall);
                using (var floor = new LinearGradientBrush(new Rectangle(0, 0, w, h), Hex("38414a"), Hex("5d666f"), LinearGradientMode.Vertical)) draw(0, floor);
                bmp.Save(path, ImageFormat.Png);
            }
        }
    }

    public static void All(string dir, string font) {
        Ground(dir + "\\chrome-ground.png", 1800, 1100, 20261212);
        Pillar(dir + "\\chrome-pillar.png", 400, 1200, 20261213);
        BarFace(dir + "\\chrome-bar.png", 2000, 200, 20261214);
        // 12 px at 2x: shown 6 px tall.
        LipPlate(dir + "\\chrome-lip-bottom.png", 1000, 12, false);
        LipPlate(dir + "\\chrome-lip-top.png", 1000, 12, true);
        // A curved silver face with light bouncing back above the bottom bevel.
        var silver = new[] {
            S(0, "a5b0bc"), S(.11, "ffffff"), S(.37, "edf2f6"), S(.58, "c0cbd6"),
            S(.85, "f4f8fb"), S(.94, "ced6de"), S(1, "818d9b")
        };
        var silverHover = new[] {
            S(0, "c5ced6"), S(.10, "ffffff"), S(.40, "f8fcff"), S(.63, "d4e0ea"),
            S(.85, "ffffff"), S(.94, "dce3ea"), S(1, "8b9baa")
        };
        var silverPressed = new[] { S(0, "93a0af"), S(.17, "c1ccd6"), S(.63, "dce4eb"), S(.94, "eff5f9"), S(1, "ffffff") };
        // Black chrome reflects the same lights, with a much darker lower face.
        var black = new[] {
            S(0, "252b33"), S(.09, "596571"), S(.34, "38434e"), S(.59, "101720"),
            S(.84, "242e38"), S(.95, "151d26"), S(1, "06090e")
        };
        var blackHover = new[] {
            S(0, "303a45"), S(.10, "657381"), S(.34, "485564"), S(.61, "1c2733"),
            S(.84, "35414e"), S(.95, "1e2934"), S(1, "0d1218")
        };
        var blackPressed = new[] { S(0, "080d14"), S(.3, "171f29"), S(1, "35404c") };
        var silverEdge = Color.FromArgb(205, 52, 61, 70); var blackEdge = Hex("0c0f12");
        var silverLit = Color.FromArgb(255, 255, 255, 255); var blackLit = Color.FromArgb(72, 255, 255, 255);
        Key(dir + "\\key-silver.png", silver, silverEdge, silverLit, false);
        Key(dir + "\\key-silver-hover.png", silverHover, silverEdge, silverLit, false);
        Key(dir + "\\key-silver-pressed.png", silverPressed, silverEdge, silverLit, true);
        Key(dir + "\\key-black.png", black, blackEdge, blackLit, false);
        Key(dir + "\\key-black-hover.png", blackHover, blackEdge, blackLit, false);
        Key(dir + "\\key-black-pressed.png", blackPressed, blackEdge, blackLit, true);
        Key(dir + "\\key-silver-focus.png", silverHover, silverEdge, silverLit, false, true);
        Key(dir + "\\key-black-focus.png", blackHover, blackEdge, blackLit, false, true);
        var field = new[] { S(0, "dde5ec"), S(.19, "f6f9fc"), S(.68, "ffffff"), S(1, "f4f8fb") };
        var plate = new[] { S(0, "b0bdca"), S(.20, "d0d9e2"), S(.75, "e4ebf1"), S(1, "f6f9fd") };
        // A field's edge stays at 3:1 or more against its white floor, so an empty field is
        // still easy to find.
        Slot(dir + "\\slot-field.png", field, Hex("6f7983"), 55);
        Slot(dir + "\\slot-field-focus.png", field, Hex("6f7983"), 55, true);
        Slot(dir + "\\slot-plate.png", plate, Hex("808c99"), 52);
        // A key cut into a rail: a shallower slot with a lighter outline, lit on its floor.
        var cut = new[] { S(0, "c4cfd9"), S(.25, "e2e9ee"), S(.78, "f6f9fb"), S(1, "e0e7ed") };
        Slot(dir + "\\key-cut.png", cut, Hex("919eab"), 30);
        Slot(dir + "\\key-cut-focus.png", cut, Hex("919eab"), 30, true);
        Groove(dir + "\\groove.png");
        Radio(dir + "\\radio.png", false);
        Radio(dir + "\\radio-on.png", true);
        Wordmark(dir + "\\wordmark.png", font, 34f, 6f);
    }
}
