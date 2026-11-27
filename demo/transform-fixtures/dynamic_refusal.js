export function evaluateDynamic(flagsmith, dynamicFlagName) {
  if (flagsmith.hasFeature(dynamicFlagName)) {
    return "enabled";
  }
  return "disabled";
}
