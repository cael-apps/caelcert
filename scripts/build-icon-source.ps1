[CmdletBinding()]
param(
    [string]$OutPng = ""
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

if ([string]::IsNullOrWhiteSpace($OutPng)) {
    $OutPng = Join-Path $PSScriptRoot "..\assets\icon-source.png"
}

$outDir = Split-Path -Parent $OutPng
if (-not [string]::IsNullOrWhiteSpace($outDir) -and -not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}

function New-RoundedRectPath {
    param(
        [float]$X,
        [float]$Y,
        [float]$Width,
        [float]$Height,
        [float]$Radius
    )
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $Radius * 2.0
    $path.AddArc($X, $Y, $d, $d, 180, 90)
    $path.AddArc($X + $Width - $d, $Y, $d, $d, 270, 90)
    $path.AddArc($X + $Width - $d, $Y + $Height - $d, $d, $d, 0, 90)
    $path.AddArc($X, $Y + $Height - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

$size = 1024
$bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($bmp)

try {
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $pad = 24.0
    $sqSize = [float]($size - 2.0 * $pad)
    $sqRadius = 215.0

    $outerPath = New-RoundedRectPath -X $pad -Y $pad -Width $sqSize -Height $sqSize -Radius $sqRadius
    try {
        $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
            [System.Drawing.PointF]::new($pad, $pad),
            [System.Drawing.PointF]::new($pad + $sqSize, $pad + $sqSize),
            [System.Drawing.Color]::FromArgb(255, 0x11, 0x16, 0x1D),
            [System.Drawing.Color]::FromArgb(255, 0x1A, 0x22, 0x2C)
        )
        try {
            $g.FillPath($bgBrush, $outerPath)
        } finally {
            $bgBrush.Dispose()
        }

        $rimInset = 10.0
        $rimPath = New-RoundedRectPath `
            -X ($pad + $rimInset) `
            -Y ($pad + $rimInset) `
            -Width ($sqSize - 2.0 * $rimInset) `
            -Height ($sqSize - 2.0 * $rimInset) `
            -Radius ($sqRadius - $rimInset)
        try {
            $rimBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
                [System.Drawing.PointF]::new($pad, $pad),
                [System.Drawing.PointF]::new($pad + $sqSize, $pad + $sqSize),
                [System.Drawing.Color]::FromArgb(255, 0x4B, 0x55, 0x63),
                [System.Drawing.Color]::FromArgb(255, 0x2B, 0x31, 0x3A)
            )
            try {
                $rimPen = New-Object System.Drawing.Pen($rimBrush, 14.0)
                try {
                    $g.DrawPath($rimPen, $rimPath)
                } finally {
                    $rimPen.Dispose()
                }
            } finally {
                $rimBrush.Dispose()
            }
        } finally {
            $rimPath.Dispose()
        }

        $edgePen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(180, 0x0B, 0x0D, 0x10), 4.0)
        try {
            $g.DrawPath($edgePen, $outerPath)
        } finally {
            $edgePen.Dispose()
        }
    } finally {
        $outerPath.Dispose()
    }

    # Emerald/Teal Security Shield (#34D399 -> #059669)
    $accentBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        [System.Drawing.PointF]::new(240.0, 190.0),
        [System.Drawing.PointF]::new(784.0, 840.0),
        [System.Drawing.Color]::FromArgb(255, 0x34, 0xD3, 0x99),
        [System.Drawing.Color]::FromArgb(255, 0x05, 0x96, 0x69)
    )
    $fillTintBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        [System.Drawing.PointF]::new(240.0, 190.0),
        [System.Drawing.PointF]::new(784.0, 840.0),
        [System.Drawing.Color]::FromArgb(60, 0x34, 0xD3, 0x99),
        [System.Drawing.Color]::FromArgb(30, 0x05, 0x96, 0x69)
    )
    try {
        $shield = New-Object System.Drawing.Drawing2D.GraphicsPath
        try {
            $shield.AddLine(512.0, 192.0, 774.0, 290.0)
            $shield.AddLine(774.0, 290.0, 774.0, 502.0)
            $shield.AddBezier(
                [System.Drawing.PointF]::new(774.0, 502.0),
                [System.Drawing.PointF]::new(774.0, 672.0),
                [System.Drawing.PointF]::new(658.0, 778.0),
                [System.Drawing.PointF]::new(512.0, 842.0)
            )
            $shield.AddBezier(
                [System.Drawing.PointF]::new(512.0, 842.0),
                [System.Drawing.PointF]::new(366.0, 778.0),
                [System.Drawing.PointF]::new(250.0, 672.0),
                [System.Drawing.PointF]::new(250.0, 502.0)
            )
            $shield.AddLine(250.0, 502.0, 250.0, 290.0)
            $shield.CloseFigure()

            $g.FillPath($fillTintBrush, $shield)
            $shieldPen = New-Object System.Drawing.Pen($accentBrush, 54.0)
            try {
                $shieldPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
                $g.DrawPath($shieldPen, $shield)
            } finally {
                $shieldPen.Dispose()
            }
        } finally {
            $shield.Dispose()
        }

        # Keyhole emblem inside shield
        $g.FillEllipse($accentBrush, 444.0, 396.0, 136.0, 136.0)
        $slot = New-RoundedRectPath -X 476.0 -Y 494.0 -Width 72.0 -Height 168.0 -Radius 24.0
        try {
            $g.FillPath($accentBrush, $slot)
        } finally {
            $slot.Dispose()
        }
    } finally {
        $accentBrush.Dispose()
        $fillTintBrush.Dispose()
    }

    $resolvedOut = [System.IO.Path]::GetFullPath($OutPng)
    $bmp.Save($resolvedOut, [System.Drawing.Imaging.ImageFormat]::Png)
    Write-Output "Generated $resolvedOut (${size}x${size})"
} finally {
    $g.Dispose()
    $bmp.Dispose()
}
