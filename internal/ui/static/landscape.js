// Draw the masthead once at display resolution. A fixed seed keeps the ridges
// aligned through theme and viewport changes.
function landscape() {
  const canvas = document.querySelector("canvas");
  const ctx = canvas.getContext("2d");
  const scale = 2;
  const width = 620, height = 175;
  canvas.width = width * scale;
  canvas.height = height * scale;
  ctx.scale(scale, scale);
  let seed = 42;
  function random() {
    seed = seed * 16807 % 2147483647;
    return seed / 2147483647;
  }
  const dark = document.documentElement.classList.contains("dark");
  const ink = dark ? "224,225,224" : "34,36,36";
  ctx.fillStyle = "#eb5739";
  ctx.beginPath();
  ctx.arc(413, 81, 36, 0, 2 * Math.PI);
  ctx.fill();

  function ridge(points, strength, trees = false) {
    // Interpolate the silhouette and add finer detail at each octave.
    const profile = new Float32Array(canvas.width);
    let start = 0;
    for (let i = 1; i < points.length; i++) {
      const end = Math.round(i * profile.length / (points.length - 1));
      for (let x = start; x < end; x++) {
        const t = (x - start) / (end - start);
        profile[x] = points[i - 1] * (1 - t) + points[i] * t;
      }
      start = end;
    }
    for (let step = 96; step >= 1; step >>= 1) {
      let a = 0;
      for (let x = 0; x < profile.length; x += step) {
        const b = (random() - .5) * Math.sqrt(step) * 1.9;
        for (let j = 0; j < step && x+j < profile.length; j++) {
          profile[x+j] += a + (b-a)*j/step;
        }
        a = b;
      }
    }
    const shade = ctx.createLinearGradient(0, Math.min(...profile), 0, height);
    shade.addColorStop(0, "rgba(" + ink + "," + strength + ")");
    shade.addColorStop(1, "rgba(" + ink + "," + strength * (trees ? 1 : .04) + ")");
    ctx.fillStyle = shade;
    for (let x = 0; x < profile.length; x++) {
      const y = profile[x];
      ctx.globalAlpha = .72 + random() * .28;
      ctx.fillRect(x/scale, y, 1/scale, height-y);
      if (trees && random() < .15) {
        const h = 3 + random() ** 3 * 15;
        for (let j = 0; j < h; j += .6) {
          const w = .25 + random()*j*.23;
          ctx.fillRect(x/scale-w, y-h+j+2, w*2, .8);
        }
      }
    }
    ctx.globalAlpha = 1;
  }
  ridge([153,145,129,106,107,90,108,98,87,101,97,108,100,82,90,114,116], .18);
  ridge([162,154,143,131,122,127,116,99,86,69,84,106,119,127,121,117,138], .32);
  ridge([172,170,159,144,126,134,121,131,137,119,124,112,102,97,111,121,134], .45);
  ridge([170,166,149,149,157,145,154,147,132,141,132,123,128,126,113,110,98], .52);
  ridge([175,175,172,172,159,167,163,168,155,147,157,147,130,126,129,109,94], .87, true);

  ctx.fillStyle = "rgb(" + ink + ")";
  for (const [x,y,s] of [[228,74,.85],[252,54,1.1],[279,62,.64],[300,46,.56],[207,60,.52]]) {
    ctx.save();
    ctx.translate(x,y);
    ctx.scale(s,s);
    ctx.fill(new Path2D("M-8 -3 Q-2 -2 0 1 Q3 -3 8 -2 Q3 -1 0 3 Q-3 0 -8 -3"));
    ctx.restore();
  }
}
