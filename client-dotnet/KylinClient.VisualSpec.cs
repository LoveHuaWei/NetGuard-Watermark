using System;
using System.Collections.Generic;
using System.Globalization;

namespace NetGuard.Kylin
{
    public sealed class KylinVisualSpec
    {
        public string Template; public string Dept; public string TimeFormat; public string FontFamily;
        public int Opacity; public int FontSize; public bool Bold;
        public int ColorR; public int ColorG; public int ColorB;
        public int SpacingX; public int SpacingY; public int Angle; public int TileOffsetX; public int TileOffsetY;
        public double LineSpacing;
        public bool Outline; public int OutlineWidth; public int OutlineAlpha; public int OutlineR; public int OutlineG; public int OutlineB;
        public bool AdaptiveColor; public int AdaptiveStrength;   // 阶段 2 仅解析存档，不参与两档规则（裁定，见 F40）

        public static KylinVisualSpec BaselineDefaults()
        {
            return new KylinVisualSpec
            {
                Template = "{username} | {dept} | {ip} | {time}",
                Dept = "核心业务研发部",
                TimeFormat = "yyyy-MM-dd HH:mm",
                FontFamily = "",
                LineSpacing = 1.45,
                Opacity = 22,
                FontSize = 13,
                Bold = false,
                ColorR = 120,
                ColorG = 120,
                ColorB = 120,
                SpacingX = 380,
                SpacingY = 240,
                Angle = -22,
                TileOffsetX = -100,
                TileOffsetY = 40,
                Outline = false,
                OutlineWidth = 0,
                OutlineAlpha = 0,
                OutlineR = 0,
                OutlineG = 0,
                OutlineB = 0,
                AdaptiveColor = true,
                AdaptiveStrength = 80
            };
        }

        // Missing or invalid keys retain baseline values; badge_font_size is deliberately
        // validated but has no destination in this stage's visual spec.
        public static bool TryFromKv(IDictionary<string, string> kv, out KylinVisualSpec spec)
        {
            spec = null;
            if (kv == null) return false;
            Dictionary<string, string> values = new Dictionary<string, string>(kv, StringComparer.Ordinal);
            KylinVisualSpec parsed = BaselineDefaults();
            string value;
            int number;
            double decimalNumber;
            if (values.TryGetValue("template", out value)) parsed.Template = value ?? "";
            if (values.TryGetValue("dept", out value)) parsed.Dept = value ?? "";
            if (values.TryGetValue("time_format", out value)) parsed.TimeFormat = value ?? "";
            if (values.TryGetValue("font_family", out value)) parsed.FontFamily = value ?? "";
            if (values.TryGetValue("opacity", out value)
                && TryParseInt(value, 1, 255, out number))
                parsed.Opacity = number < 8 ? 8 : number;
            if (values.TryGetValue("font_size", out value)
                && TryParseInt(value, 8, 60, out number)) parsed.FontSize = number;
            values.TryGetValue("badge_font_size", out value);
            TryParseInt(value, 8, 60, out number);
            if (values.TryGetValue("is_bold", out value) && value == "1") parsed.Bold = true;
            if (values.TryGetValue("color_rgb", out value))
                TryParseRgb(value, ref parsed.ColorR, ref parsed.ColorG, ref parsed.ColorB);
            if (values.TryGetValue("spacing_x", out value)
                && TryParseInt(value, 60, 800, out number)) parsed.SpacingX = number;
            if (values.TryGetValue("spacing_y", out value)
                && TryParseInt(value, 40, 600, out number)) parsed.SpacingY = number;
            if (values.TryGetValue("angle", out value)
                && TryParseInt(value, -45, 45, out number)) parsed.Angle = number;
            if (values.TryGetValue("line_spacing", out value)
                && double.TryParse(value == null ? null : value.Trim(), NumberStyles.Float,
                    CultureInfo.InvariantCulture, out decimalNumber)
                && !double.IsNaN(decimalNumber) && !double.IsInfinity(decimalNumber)
                && decimalNumber >= 1.0 && decimalNumber <= 2.5) parsed.LineSpacing = decimalNumber;
            if (values.TryGetValue("tile_offset_x", out value)
                && TryParseInt(value, -2000, 2000, out number)) parsed.TileOffsetX = number;
            if (values.TryGetValue("tile_offset_y", out value)
                && TryParseInt(value, -2000, 2000, out number)) parsed.TileOffsetY = number;
            if (values.TryGetValue("wm_outline", out value) && value == "1") parsed.Outline = true;
            if (values.TryGetValue("wm_outline_width", out value)
                && TryParseInt(value, 0, 8, out number)) parsed.OutlineWidth = number;
            if (values.TryGetValue("wm_outline_alpha", out value)
                && TryParseInt(value, 0, 255, out number)) parsed.OutlineAlpha = number;
            if (values.TryGetValue("wm_outline_color_rgb", out value))
                TryParseRgb(value, ref parsed.OutlineR, ref parsed.OutlineG, ref parsed.OutlineB);
            if (values.TryGetValue("adaptive_color", out value) && (value == "0" || value == "1"))
                parsed.AdaptiveColor = value == "1";
            if (values.TryGetValue("adaptive_strength", out value)
                && TryParseInt(value, 0, 100, out number)) parsed.AdaptiveStrength = number;
            spec = parsed;
            return true;
        }

        public static bool TryParseKvLines(string text, out IDictionary<string, string> kv)
        {
            Dictionary<string, string> values = new Dictionary<string, string>(StringComparer.Ordinal);
            kv = values;
            if (string.IsNullOrEmpty(text)) return true;
            string[] lines = text.Replace("\r\n", "\n").Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                int equals = lines[i].IndexOf('=');
                if (equals < 0) continue;
                string key = lines[i].Substring(0, equals).Trim();
                values[key] = lines[i].Substring(equals + 1);
            }
            return true;
        }

        private static bool TryParseInt(string value, int minimum, int maximum, out int number)
        {
            return int.TryParse(value == null ? null : value.Trim(), NumberStyles.Integer,
                CultureInfo.InvariantCulture, out number) && number >= minimum && number <= maximum;
        }

        private static bool TryParseRgb(string value, ref int red, ref int green, ref int blue)
        {
            if (value == null) return false;
            string[] channels = value.Split(',');
            if (channels.Length != 3) return false;
            int r;
            int g;
            int b;
            if (!TryParseInt(channels[0], 0, 255, out r)
                || !TryParseInt(channels[1], 0, 255, out g)
                || !TryParseInt(channels[2], 0, 255, out b)) return false;
            red = r;
            green = g;
            blue = b;
            return true;
        }
    }
}
