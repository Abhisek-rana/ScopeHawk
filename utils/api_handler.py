import time
import random
import requests


class APIRequestError(Exception):
    
    pass


_RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


def get_with_retry(url: str, params: dict | None = None, headers: dict | None = None,
                    timeout: int = 15, max_retries: int = 3,
                    base_delay: float = 1.0) -> requests.Response:
    
    last_exception = None

    for attempt in range(max_retries + 1):
        try:
            response = requests.get(url, params=params, headers=headers, timeout=timeout)
        except requests.exceptions.RequestException as e:
            last_exception = e
            if attempt < max_retries:
                delay = _backoff_delay(base_delay, attempt)
                print(f"    [!] Request failed ({e}), retrying in {delay:.1f}s "
                      f"(attempt {attempt + 1}/{max_retries})...")
                time.sleep(delay)
                continue
            raise APIRequestError(
                f"Request to {url} failed after {max_retries} retries: {last_exception}"
            )

        if response.status_code not in _RETRYABLE_STATUS_CODES:
            return response

        if attempt < max_retries:
            delay = _backoff_delay(base_delay, attempt)
            print(f"    [!] HTTP {response.status_code} from {url}, retrying in {delay:.1f}s "
                  f"(attempt {attempt + 1}/{max_retries})...")
            time.sleep(delay)
        else:
            
            return response

    
    raise APIRequestError(f"Request to {url} failed unexpectedly.")


def _backoff_delay(base_delay: float, attempt: int) -> float:
    
    exponential = base_delay * (2 ** attempt)
    jitter = random.uniform(0, exponential * 0.3)
    return exponential + jitter


