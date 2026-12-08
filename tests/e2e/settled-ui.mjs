// axe measures colours as rendered at the moment of the scan. A tooltip or
// dialog that is still fading in yields blended intermediate colours and a
// contrast finding that no user sees once the transition has ended. Every axe
// scan therefore waits for finite CSS transitions and animations to finish;
// deliberate infinite animations (status pulses) do not block the scan.
export async function waitForSettledUi(page, { timeoutMs = 2_000 } = {}) {
  await page.evaluate(async limit => {
    const finite = document.getAnimations().filter(animation => {
      const iterations = animation.effect?.getComputedTiming?.().iterations;
      return animation.playState === "running" && iterations !== Infinity;
    });
    if (!finite.length) return;
    await Promise.race([
      Promise.allSettled(finite.map(animation => animation.finished)),
      new Promise(resolve => setTimeout(resolve, limit))
    ]);
  }, timeoutMs);
}
