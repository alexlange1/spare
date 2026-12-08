/** The phone's CSS width in the console: as tall as the viewport allows below the header, never wider than
 *  420 px or its column. ``aspect`` is the screen's width / height. */
export function screenWidth(aspect: number): string {
  return `min(100%, 420px, calc((100svh - 150px) * ${aspect.toFixed(4)}))`;
}
