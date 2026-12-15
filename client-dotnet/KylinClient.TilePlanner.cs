using System;
using System.Collections.Generic;
using System.Globalization;

namespace NetGuard.Kylin
{
    public sealed class KylinPageIdentity { public string Username; public string Dept; public string Ip; }

    public static class KylinTilePlanner
    {
        public static KylinVisualFrame Plan(KylinVisualSpec spec, KylinX11Output output,
            KylinPageIdentity page, DateTime now, Func<KylinRect, int> sampleLuminance)
        {
            string text = Substitute(spec.Template, page, now, spec.TimeFormat);
            List<KylinDrawCommand> commands = new List<KylinDrawCommand>();
            for (int y = spec.TileOffsetY; y < output.Height; y += spec.SpacingY)
            {
                for (int x = spec.TileOffsetX; x < output.Width; x += spec.SpacingX)
                {
                    int red = spec.ColorR;
                    int green = spec.ColorG;
                    int blue = spec.ColorB;
                    if (spec.AdaptiveColor && sampleLuminance(new KylinRect
                    {
                        X = x,
                        Y = y,
                        Width = spec.SpacingX,
                        Height = spec.SpacingY
                    }) < 128)
                    {
                        red = 255;
                        green = 255;
                        blue = 255;
                    }
                    commands.Add(new KylinDrawCommand
                    {
                        X = x,
                        Y = y,
                        AngleDegrees = spec.Angle,
                        Text = text,
                        FontFamily = spec.FontFamily,
                        FontSize = spec.FontSize,
                        Bold = spec.Bold,
                        R = red,
                        G = green,
                        B = blue,
                        Alpha = spec.Opacity,
                        OutlineWidth = spec.Outline ? spec.OutlineWidth : 0,
                        OutlineAlpha = spec.Outline ? spec.OutlineAlpha : 0,
                        OutlineR = spec.Outline ? spec.OutlineR : 0,
                        OutlineG = spec.Outline ? spec.OutlineG : 0,
                        OutlineB = spec.Outline ? spec.OutlineB : 0
                    });
                }
            }
            return new KylinVisualFrame { Commands = commands };
        }

        private static string Substitute(string template, KylinPageIdentity page, DateTime now, string timeFormat)
        {
            string text = template ?? "";
            text = text.Replace("{username}", ValueOrDash(page == null ? null : page.Username));
            text = text.Replace("{dept}", ValueOrDash(page == null ? null : page.Dept));
            text = text.Replace("{ip}", ValueOrDash(page == null ? null : page.Ip));
            return text.Replace("{time}", ValueOrDash(now.ToString(timeFormat, CultureInfo.InvariantCulture)));
        }

        private static string ValueOrDash(string value)
        {
            return string.IsNullOrEmpty(value) ? "-" : value;
        }
    }
}
