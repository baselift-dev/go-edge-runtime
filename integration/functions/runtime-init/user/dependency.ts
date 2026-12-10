const read = () => {
  try {
    return Deno.readTextFileSync("asset.txt").trim();
  } catch (error) {
    return error.name;
  }
};

export const dependencyValues = [["dependency-initial", read()]];
queueMicrotask(() => dependencyValues.push(["dependency-microtask", read()]));
await Promise.resolve();
dependencyValues.push(["dependency-resolved-await", read()]);
await Deno.readTextFile("asset.txt");
dependencyValues.push(["dependency-io-await", read()]);
