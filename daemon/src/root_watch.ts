// Root-watch Device workflow entrypoints. Pure projection lives in root_watch_model.
import {prepareDeviceRootWatch, startDeviceRootWatch, statusDeviceRootWatch, readDeviceRootWatch, stopDeviceRootWatch} from "./root_watch_device.ts";
export const prepareRootWatch=prepareDeviceRootWatch;

export const startRootWatch=startDeviceRootWatch;

export const rootWatchStatus=statusDeviceRootWatch;

export const readRootWatch=readDeviceRootWatch;

export const stopRootWatch=stopDeviceRootWatch;
