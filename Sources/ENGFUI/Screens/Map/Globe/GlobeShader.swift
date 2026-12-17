nonisolated enum GlobeShader {
    static let source = """
    #include <metal_stdlib>
    using namespace metal;

    struct Uniforms {
        float4 right, up, forward;
        float4 view;
        float4 shape;
        float4 middle;
        float4 ocean, deep, glow, grid, line;
    };

    struct Corner { packed_float2 at; uint country; };
    struct Side { packed_float2 from, to; uint country; };
    struct Arc { float4 ends; float4 color; float4 style; };
    struct Spot { float4 at; float4 color; float4 ring; };

    struct Placed { float2 pixel; float facing; };

    static float3 onSphere(float2 degrees) {
        float2 r = degrees * (M_PI_F / 180.0);
        return float3(cos(r.y) * cos(r.x), cos(r.y) * sin(r.x), sin(r.y));
    }

    static Placed globe(float3 p, constant Uniforms &u) {
        float2 d = float2(dot(p, u.right.xyz), dot(p, u.up.xyz));
        float z = dot(p, u.forward.xyz);
        float hidden = z < 0.0 ? max(length(d) - 1.0, z) : z;
        return { u.view.zw + float2(d.x, -d.y) * u.shape.x, hidden };
    }

    static float2 flatMap(float2 degrees, constant Uniforms &u) {
        float2 d = degrees - u.middle.xy;
        return u.view.zw + float2(d.x, -d.y) * u.shape.z;
    }

    static Placed place(float2 degrees, constant Uniforms &u) {
        Placed a = globe(onSphere(degrees), u);
        a.pixel = mix(a.pixel, flatMap(degrees, u), u.shape.y);
        a.facing = mix(a.facing, 1.0, u.shape.y);
        return a;
    }

    static float4 clip(float2 pixel, constant Uniforms &u) {
        return float4(pixel.x / u.view.x * 2.0 - 1.0, 1.0 - pixel.y / u.view.y * 2.0, 0.0, 1.0);
    }


    struct Screen { float4 position [[position]]; };

    vertex Screen oceanVertex(uint id [[vertex_id]]) {
        float2 c = float2((id << 1) & 2, id & 2);
        return { float4(c * 2.0 - 1.0, 0.0, 1.0) };
    }

    static float gridLine(float value, float step, float width) {
        float d = abs(fract(value / step + 0.5) - 0.5) * step;
        return 1.0 - smoothstep(0.0, width, d);
    }

    fragment float4 oceanFragment(Screen in [[stage_in]], constant Uniforms &u [[buffer(0)]]) {
        float2 d = (in.position.xy - u.view.zw) / u.shape.x;
        d.y = -d.y;
        float rho = length(d), pixel = 1.0 / u.shape.x;
        float4 color = float4(0.0);
        float air = exp(-max(rho - 1.0, 0.0) * 24.0) * u.glow.a * (0.75 + 0.25 * dot(normalize(d + 1e-5), normalize(float2(-0.6, 0.8))));
        color = float4(u.glow.rgb * air, air);
        if (rho < 1.0 + pixel) {
            float z = sqrt(max(0.0, 1.0 - rho * rho));
            float light = clamp(dot(float3(d, z), normalize(float3(-0.45, 0.55, 0.75))), 0.0, 1.0);
            float3 sea = mix(u.deep.rgb, u.ocean.rgb, light);
            float3 p = d.x * u.right.xyz + d.y * u.up.xyz + z * u.forward.xyz;
            float latitude = asin(clamp(p.z, -1.0, 1.0)) * 180.0 / M_PI_F;
            float longitude = atan2(p.y, p.x) * 180.0 / M_PI_F;
            float one = 57.3 * pixel * 1.2;
            float lines = max(gridLine(latitude, 15.0, one / max(z, 0.15)),
                              gridLine(longitude, 15.0, one / max(z * cos(asin(clamp(p.z, -1.0, 1.0))), 0.08)) * step(abs(latitude), 80.0));
            sea = mix(sea, u.grid.rgb, lines * u.grid.a * smoothstep(0.0, 0.35, z));
            sea = mix(sea, u.glow.rgb, pow(1.0 - z, 4.0) * 0.45 * u.glow.a);
            float edge = clamp((1.0 - rho) / pixel + 0.5, 0.0, 1.0);
            color = mix(color, float4(sea, 1.0), edge);
        }
        float4 sheet = float4(u.ocean.rgb, 1.0);
        return mix(color, sheet, u.shape.y);
    }


    struct Land { float4 position [[position]]; float4 color; float front [[clip_distance]] [1]; };
    struct LandPixel { float4 position [[position]]; float4 color; };

    vertex Land landVertex(uint id [[vertex_id]], const device Corner *corners [[buffer(0)]], constant Uniforms &u [[buffer(1)]],
                           const device float4 *colors [[buffer(2)]]) {
        Corner c = corners[id];
        Placed p = place(float2(c.at), u);
        float4 color = colors[c.country];
        float shade = mix(0.72 + 0.28 * smoothstep(0.0, 0.8, p.facing), 1.0, u.shape.y);
        return { clip(p.pixel, u), float4(color.rgb * shade, color.a), { p.facing } };
    }

    fragment float4 landFragment(LandPixel in [[stage_in]]) {
        return float4(in.color.rgb * in.color.a, in.color.a);
    }


    vertex Land sideVertex(uint id [[vertex_id]], uint n [[instance_id]], const device Side *sides [[buffer(0)]],
                           constant Uniforms &u [[buffer(1)]], const device float4 *colors [[buffer(2)]]) {
        Side s = sides[n];
        Placed a = place(float2(s.from), u), b = place(float2(s.to), u);
        float2 along = b.pixel - a.pixel;
        float2 across = length(along) > 1e-4 ? normalize(float2(-along.y, along.x)) : float2(0.0);
        float4 own = colors[s.country];
        float width = max(own.w, 1.0) * u.shape.w;
        Placed p = (id & 2) ? b : a;
        float2 pixel = p.pixel + across * ((id & 1) ? 0.5 : -0.5) * width;
        float fade = mix(smoothstep(0.0, 0.3, p.facing), 1.0, u.shape.y);
        float4 color = own.w > 1.0 ? float4(own.rgb, 1.0) : u.line;
        return { clip(pixel, u), float4(color.rgb, color.a * fade), { p.facing } };
    }


    struct Beam { float4 position [[position]]; float4 color; float facing; float along; float across; float4 style [[flat]]; float span [[flat]]; };

    static Placed onArc(float t, Arc arc, constant Uniforms &u) {
        float3 a = onSphere(arc.ends.xy), b = onSphere(arc.ends.zw);
        float angle = acos(clamp(dot(a, b), -1.0, 1.0));
        float3 p = angle < 1e-3 ? mix(a, b, t) : (sin((1.0 - t) * angle) * a + sin(t * angle) * b) / max(sin(angle), 1e-4);
        float lift = arc.style.w * (0.04 + 0.42 * angle / M_PI_F) * 4.0 * t * (1.0 - t);
        Placed round = globe(normalize(p) * (1.0 + lift), u);
        float2 from = flatMap(arc.ends.xy, u), to = flatMap(arc.ends.zw, u);
        float2 flat = mix(from, to, t) - float2(0.0, length(to - from) * 0.6 * t * (1.0 - t) * arc.style.w);
        return { mix(round.pixel, flat, u.shape.y), mix(round.facing, 1.0, u.shape.y) };
    }

    constant int arcSteps = 64;

    vertex Beam arcVertex(uint id [[vertex_id]], uint n [[instance_id]], const device Arc *arcs [[buffer(0)]], constant Uniforms &u [[buffer(1)]]) {
        Arc arc = arcs[n];
        float t = float(id / 2) / float(arcSteps), small = 0.5 / float(arcSteps);
        Placed p = onArc(t, arc, u);
        float2 along = onArc(min(t + small, 1.0), arc, u).pixel - onArc(max(t - small, 0.0), arc, u).pixel;
        float2 across = length(along) > 1e-4 ? normalize(float2(-along.y, along.x)) : float2(0.0);
        float side = (id & 1) ? 1.0 : -1.0;
        float2 pixel = p.pixel + across * side * arc.style.x * 2.5 * u.shape.w;
        float span = acos(clamp(dot(onSphere(arc.ends.xy), onSphere(arc.ends.zw)), -1.0, 1.0));
        return { clip(pixel, u), arc.color, p.facing, t, side * 2.5, arc.style, span };
    }

    fragment float4 arcFragment(Beam in [[stage_in]], constant Uniforms &u [[buffer(0)]]) {
        if (in.facing < 0.0) discard_fragment();
        float d = abs(in.across);
        float line = 1.0 - smoothstep(0.38, 0.62, d);
        float casing = (1.0 - smoothstep(0.85, 1.15, d)) * 0.6;
        float glow = exp(-d * d * 1.6) * 0.30;
        if (in.style.z > 0.0 && fract(in.along * in.span * 26.0) > 0.6) { line = 0.0; casing = 0.0; glow *= 0.4; }
        float4 sum = float4(in.color.rgb, 1.0) * glow;
        sum = float4(float3(u.middle.w), 1.0) * casing + sum * (1.0 - casing);
        sum = float4(in.color.rgb, 1.0) * line + sum * (1.0 - line);
        if (in.style.y > 0.0) {
            float head = fract(u.middle.z * 0.35 + in.style.y);
            float behind = head - in.along;
            float tail = behind >= 0.0 ? exp(-behind * 9.0) : exp(behind * 160.0);
            float comet = tail * (1.0 - smoothstep(0.5, 1.4, d));
            sum = float4(mix(in.color.rgb, float3(1.0), tail * 0.65 * line), 1.0) * comet + sum * (1.0 - comet);
        }
        return sum * in.color.a * smoothstep(0.0, 0.015, in.along);
    }


    struct Dot { float4 position [[position]]; float2 at; float4 color; float4 ring; float facing; float radius [[flat]]; float pulse [[flat]]; };

    vertex Dot spotVertex(uint id [[vertex_id]], uint n [[instance_id]], const device Spot *spots [[buffer(0)]], constant Uniforms &u [[buffer(1)]]) {
        Spot s = spots[n];
        Placed p = place(s.at.xy, u);
        float2 corner = float2((id & 1) ? 1.0 : -1.0, (id & 2) ? 1.0 : -1.0);
        float radius = s.at.z * u.shape.w, reach = radius * (s.at.w > 0.0 ? 3.2 : 1.8) + 2.0;
        return { clip(p.pixel + corner * reach, u), corner * reach, s.color, s.ring, p.facing, radius, s.at.w };
    }

    fragment float4 spotFragment(Dot in [[stage_in]], constant Uniforms &u [[buffer(0)]]) {
        float shown = smoothstep(0.0, 0.12, in.facing);
        if (shown <= 0.0) discard_fragment();
        float d = length(in.at), edge = 1.5 * u.shape.w;
        float disc = clamp(in.radius - d + 0.5, 0.0, 1.0);
        float inner = clamp(in.radius - edge - d + 0.5, 0.0, 1.0);
        float halo = exp(-max(d - in.radius, 0.0) / (in.radius * 0.35)) * 0.28 * (1.0 - smoothstep(in.radius * 1.5, in.radius * 1.8, d));
        float3 color = mix(in.ring.rgb, in.color.rgb, inner);
        float alpha = max(disc * in.color.a, halo * in.color.a);
        if (disc <= 0.0) color = in.color.rgb;
        if (in.pulse > 0.0) {
            float grow = fract(u.middle.z * 0.5 + in.pulse), at = in.radius * (1.0 + 2.0 * grow);
            float wave = (1.0 - smoothstep(0.0, 1.6 * u.shape.w, abs(d - at))) * (1.0 - grow) * 0.7 * in.color.a;
            if (wave > alpha) { alpha = wave; color = in.color.rgb; }
        }
        return float4(color * alpha, alpha) * shown;
    }
    """
}
