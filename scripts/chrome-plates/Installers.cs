using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

// Compose the same plates as the desktop app into the fixed areas the native
// installers give us. All instructions and controls remain native text.
public static class Installers {
    static void Draw(Graphics g, Image image, Rectangle rect, float opacity = 1, float gain = 1, float offset = 0) {
        using (var attrs = new ImageAttributes()) {
            var matrix = new ColorMatrix();
            matrix.Matrix33 = opacity;
            matrix.Matrix00 = matrix.Matrix11 = matrix.Matrix22 = gain;
            matrix.Matrix40 = matrix.Matrix41 = matrix.Matrix42 = offset;
            attrs.SetColorMatrix(matrix);
            attrs.SetWrapMode(WrapMode.TileFlipXY);
            g.DrawImage(image, rect, 0, 0, image.Width, image.Height, GraphicsUnit.Pixel, attrs);
        }
    }

    static void Lock(Graphics g, Image logo, int cx, int top, int height) {
        int width = (int)Math.Round((double)logo.Width * height / logo.Height);
        var rect = new Rectangle(cx - width / 2, top, width, height);
        // Offset contact shadow from the actual silhouette of the lock.
        int r = Math.Max(1, height / 32);
        for (int x = -3; x <= 3; x++) for (int y = -3; y <= 3; y++) {
            var shade = rect;
            shade.Offset(x * r / 3, (y + 3) * r / 3);
            Draw(g, logo, shade, (float)(.022 * Math.Exp(-(x*x + y*y) / 6.0)), 0);
        }
        Draw(g, logo, rect);
    }

    static void Name(Graphics g, Image mark, int cx, int top, int width, bool dark = false) {
        int height = (int)Math.Round((double)mark.Height * width / mark.Width);
        Draw(g, mark, new Rectangle(cx - width / 2, top, width, height), 1, dark ? -.55f : 1, dark ? 1 : 0);
    }

    // NSIS Modern UI uses 24-bit BMPs. Work at twice the nominal resolution
    // before sampling to the native wizard slots.
    static void Windows(string dir, Image pillar, Image ground, Image bar, Image lip, Image logo, Image mark) {
        using (var side = new Bitmap(328, 628))
        using (var header = new Bitmap(300, 114))
        using (var s = Graphics.FromImage(side))
        using (var h = Graphics.FromImage(header)) {
            s.InterpolationMode = h.InterpolationMode = InterpolationMode.HighQualityBicubic;
            Draw(s, pillar, new Rectangle(0, 0, 328, 628));
            Draw(s, ground, new Rectangle(10, 0, 308, 628), .50f);
            Draw(s, lip, new Rectangle(0, 616, 328, 12));
            Lock(s, logo, 164, 130, 250);
            Name(s, mark, 164, 418, 244);
            Draw(h, bar, new Rectangle(0, 0, 300, 114));
            Draw(h, lip, new Rectangle(0, 106, 300, 8));
            Lock(h, logo, 48, 12, 80);
            Name(h, mark, 184, 32, 188);
            SaveBitmap(side, Path.Combine(dir, "sidebar.bmp"));
            SaveBitmap(header, Path.Combine(dir, "header.bmp"));
        }
    }

    static void SaveBitmap(Bitmap source, string file) {
        using (var bmp = new Bitmap(source.Width / 2, source.Height / 2, PixelFormat.Format24bppRgb))
        using (var g = Graphics.FromImage(bmp)) {
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            Draw(g, source, new Rectangle(0, 0, bmp.Width, bmp.Height));
            bmp.Save(file, ImageFormat.Bmp);
        }
    }

    // The Installer step list occupies the upper left, with the navigation
    // buttons at the foot. Keep the lock in the open area between the two.
    static void Mac(string dir, Image pillar, Image ground, Image logo, Image mark, bool dark) {
        using (var bmp = new Bitmap(1240, 836))
        using (var g = Graphics.FromImage(bmp)) {
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            // Dark Aqua uses white step labels. Lower the plate luminance
            // behind native text, keeping the original silver lock intact.
            float gain = dark ? .72f : 1, offset = dark ? -.41f : 0;
            Draw(g, ground, new Rectangle(0, 0, 1240, 836), 1, gain, offset);
            Draw(g, pillar, new Rectangle(0, 0, 320, 836), 1, gain, offset);
            Lock(g, logo, 160, 464, 164);
            Name(g, mark, 160, 652, 208, dark);
            bmp.Save(Path.Combine(dir, dark ? "chrome-dark.png" : "chrome.png"), ImageFormat.Png);
        }
    }

    public static void All(string work, string assets, string packaging) {
        using (var logo = Image.FromFile(Path.Combine(assets, "lockwell-logo.png")))
        using (var mark = Image.FromFile(Path.Combine(work, "wordmark.png")))
        using (var pillar = Image.FromFile(Path.Combine(work, "chrome-pillar.png")))
        using (var ground = Image.FromFile(Path.Combine(work, "chrome-ground.png")))
        using (var bar = Image.FromFile(Path.Combine(work, "chrome-bar.png")))
        using (var lip = Image.FromFile(Path.Combine(work, "chrome-lip-bottom.png"))) {
            Windows(Path.Combine(packaging, "windows"), pillar, ground, bar, lip, logo, mark);
            string resources = Path.Combine(packaging, "macos", "resources");
            Mac(resources, pillar, ground, logo, mark, false);
            Mac(resources, pillar, ground, logo, mark, true);
        }
    }
}
