import { isRestrictedUrl } from '../shared/validation';
import { initLinkMonitor } from './link-monitor';
import { initPageMonitor } from './page-monitor';
import { initScriptMonitor } from './script-monitor';

if (!isRestrictedUrl(window.location.href)) {
  initLinkMonitor();
  initPageMonitor();
  initScriptMonitor();
}
