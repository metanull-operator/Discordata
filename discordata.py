from flask import Flask, request, abort
import hmac
import hashlib
from flask_talisman import Talisman
import json
import requests
from datetime import datetime
import os
import ipaddress
import logging
import time
import argparse
import threading
import random
import string

from gunicorn.app.base import BaseApplication

import signature_verification

HMAC_HEADER_NAME = 'x-payload-digest'
SUMSUB_BASE_URL = "https://api.sumsub.com"

REQUEST_TIMEOUT = 60

# List of event types to publish to Discord
ALLOWED_EVENT_TYPES = [
    "applicantReviewed"
]

ALLOWED_REVIEW_ANSWERS = [
    "GREEN",
    "RED"
]

PROGRAM_PARTICIPATION_LOOKUP = {
    "grantsProgramParticipant": "Grants Program",
    "voProgramParticipant": "Verified Operator Program",
    "serviceProviderParticipant": "Service Provider",
    "communityProgramParticipant": "Community Program (CAP, Divers)",
    "otherParticipant": "Other"
}


def optional_int(value):
    """Parse a whole number, treating a blank value as "not set"."""
    value = value.strip()
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"must be a whole number or blank, not '{value}'") from None


app = Flask(__name__)
Talisman(app)  # Adds HTTPS and security headers

# Configuration is read from environment variables at import time, so it also applies when a WSGI
# server loads the app directly (e.g. `gunicorn discordata:app`). Command-line flags, parsed only
# when discordata.py is run as a script (see parse_args() and __main__), override these values.
log_level = os.environ.get('LOG_LEVEL', 'INFO').upper()
LOG_LEVEL = log_level
signature_message = os.environ.get('SIGNATURE_MESSAGE') or None
eth_rpc_url = os.environ.get('ETH_RPC_URL') or None
# Checked here, at startup: an unknown policy would otherwise make every signature check fail later.
contract_wallet_policy = signature_verification.normalise_policy(
    os.environ.get('CONTRACT_WALLET_POLICY', signature_verification.DEFAULT_POLICY))
acceptable_risk_score = int(os.environ.get('ACCEPTABLE_RISK_SCORE', 20))
polling_max_retries = int(os.environ.get('POLLING_MAX_RETRIES', 10))
polling_delay = int(os.environ.get('POLLING_DELAY', 5))
medium_risk_score = optional_int(os.environ.get('MEDIUM_RISK_SCORE', ''))  # None means there is no medium level


def check_medium_risk_score(medium, acceptable):
    """Stop startup if the medium level sits below the acceptable level."""
    if medium is not None and medium < acceptable:
        raise ValueError(f"MEDIUM_RISK_SCORE ({medium}) must not be lower than "
                         f"ACCEPTABLE_RISK_SCORE ({acceptable}). Leave it blank for no medium level.")


check_medium_risk_score(medium_risk_score, acceptable_risk_score)

# Configure logging
logging.basicConfig(level=log_level)
logger = logging.getLogger('werkzeug')  # Get the default Flask logger
logger.setLevel(log_level)

# Get secrets from environment variables
WEBHOOK_SECRET = os.environ.get('WEBHOOK_SECRET')
DISCORD_WEBHOOK_URL = os.environ.get('DISCORD_WEBHOOK_URL')
SUMSUB_SECRET_KEY = os.environ.get('SUMSUB_SECRET_KEY')
SUMSUB_APP_TOKEN = os.environ.get('SUMSUB_APP_TOKEN')

# Get allowed IPs from environment variable
# Example format: "192.168.1.1,10.0.0.0/24"
ALLOWED_IPS = os.environ.get('ALLOWED_IPS', '0.0.0.0/0')  # Allow all by default

# Parse allowed IPs into a list of ipaddress objects
allowed_ips = [ipaddress.ip_network(ip.strip()) for ip in ALLOWED_IPS.split(',') if ip.strip()]

# Check that the secrets are provided
if not WEBHOOK_SECRET or not DISCORD_WEBHOOK_URL:
    raise Exception("Missing WEBHOOK_SECRET or DISCORD_WEBHOOK_URL environment variables")

def verify_signature(request):
    """Verify the webhook request signature."""
    signature = request.headers.get(HMAC_HEADER_NAME)
    if not signature:
        return False

    # Compute HMAC SHA256 signature
    computed_signature = hmac.new(
        WEBHOOK_SECRET.encode(),
        request.data,
        hashlib.sha256
    ).hexdigest()

    return hmac.compare_digest(computed_signature, signature)

def is_ip_allowed(ip):
    """Check if the provided IP address is allowed."""
    ip_addr = ipaddress.ip_address(ip)
    return any(ip_addr in network for network in allowed_ips)

@app.before_request
def limit_remote_addr():
    """Filter requests based on client IP address."""
    client_ip = request.remote_addr
    if not is_ip_allowed(client_ip):
        # Log unauthorized access attempts
        logger.warning(f"Unauthorized access attempt from IP: {client_ip}")
        # Drop the request immediately with a 403 Forbidden status
        abort(403, description="Forbidden: Access is denied.")


def generate_unique_id(length=20):
    """Generate a unique ID similar to the examples."""
    characters = string.ascii_lowercase + string.digits  # Lowercase letters and digits
    return ''.join(random.choices(characters, k=length))


@app.route('/webhook', methods=['POST'])
def webhook_listener():
    """Endpoint to receive webhook data."""
    logger.info(f"Received request from {request.remote_addr}")
    logger.debug(f"Headers: {request.headers}")
    logger.debug(f"Body: {request.data}")

    # Verify the request signature
    if not verify_signature(request):
        logger.warning(f"Invalid signature from IP: {request.remote_addr}")
        abort(400, 'Invalid signature')

    # Parse the JSON payload
    try:
        data = request.get_json()
    except Exception as e:
        logger.error(f"Invalid JSON payload: {e}")
        abort(400, 'Invalid JSON payload')

    applicant_id = data.get('applicantId')
    logger.info(f"Applicant ID: {applicant_id}")
    if not applicant_id:
        logger.error("Missing applicantId in the request data")
        abort(400, 'Missing applicantId')

    # Check if the event type is allowed for processing
    event_type = data.get('type', 'Unknown Event')
    if ALLOWED_EVENT_TYPES and event_type not in ALLOWED_EVENT_TYPES:
        logger.info(f"Skipping event of type '{event_type}' for applicant ID {applicant_id}")
        return '', 200  # Exit early if event type is not in the allowed list

    # Check if the event type is allowed for processing
    level_name = data.get('levelName')
    if level_name == 'ubo-basic-kyc-level':
        logger.info(f"Skipping event of levelName 'ubo-basic-kyc-level' for applicant ID {applicant_id}")
        return '', 200  # Exit early if event type is not in the allowed list

    # Check if reviewAnswer is in the allowed list
    review_result = data.get('reviewResult', {})
    review_answer = review_result.get('reviewAnswer')
    if ALLOWED_REVIEW_ANSWERS and review_answer not in ALLOWED_REVIEW_ANSWERS:
        logger.info(f"Skipping event for applicant ID {applicant_id} with reviewAnswer '{review_answer}'")
        return '', 200  # Exit early if reviewAnswer is not allowed

    # Offload the address scoring and Discord notification
    logger.info(f"Offloading processing for applicant ID: {applicant_id}")
    threading.Thread(target=process_webhook_data, args=(applicant_id, data)).start()

    return '', 200  # Respond immediately


def process_webhook_data(applicant_id, data):

    wallet_address = None
    signature_hash = None
    program_participation = None
    is_valid_signature = False
    address_score = None

    try:
        # Retrieve applicant data
        app_data = get_applicant_data(applicant_id)

        review_result = data.get('reviewResult', {})
        screening_status = review_result.get('reviewAnswer')

        event_type = data.get('type', 'Unknown Event')

        for questionnaire in app_data.get('questionnaires', []):
            if questionnaire.get('id') == 'web3Identity':
                sections = questionnaire.get('sections', {})
                identity_section = sections.get('identity', {})
                program_section = sections.get('program', {})
                proof_of_ownership_section = sections.get('proofOfOwnership', {})
                identity_items = identity_section.get('items', {})
                program_items = program_section.get('items', {})
                signature_items = proof_of_ownership_section.get('items', {})
                wallet_address = identity_items.get('walletAddress', {}).get('value', None)
                signature_hash = signature_items.get('signatureHash', {}).get('value', None)
                program_participation = program_items.get('programParticipation', {}).get('value', None)
                break  # Exit loop once the desired questionnaire is found

        # Log the wallet address and signature hash for debugging
        logger.debug(f"Wallet Address: {wallet_address}")
        logger.debug(f"Signature Hash: {signature_hash}")

        if screening_status == "GREEN":
            if wallet_address:
                if signature_message and signature_hash:
                    is_valid_signature = verify_ethereum_signature(
                        signature_message,
                        signature_hash,
                        wallet_address
                    )

                if is_valid_signature:
                    # The tag means the applicant proved they own the wallet, whatever its risk score. It is added
                    # before the score lookup so that a failed lookup cannot lose it.
                    add_custom_tags(applicant_id, ['Verified Wallet'])
                    address_score = get_address_score(applicant_id, wallet_address)
                else:
                    add_custom_tags(applicant_id, ['Invalid Hash'])
                    address_score = None

        # Prepare and send Discord message
        message = format_message(applicant_id, event_type, screening_status, wallet_address, is_valid_signature, address_score, program_participation)
        send_to_discord(message)

        logger.info(f"Successfully processed and sent data for applicant ID: {applicant_id}")
    except Exception as e:
        logger.error(f"Error processing webhook data for applicant ID {applicant_id}: {e}")


def submit_address_request(applicant_id, wallet_address):
    external_txn_id = generate_unique_id(20)

    url = f"{SUMSUB_BASE_URL}/resources/applicants/{applicant_id}/kyt/txns/-/data"

    payload = {
        "txnId": external_txn_id,
        "type": "finance",  # Transaction type
        "info": {
            "direction": "out",
            "currencyCode": "ETH",  # Ethereum
            "amount": "0.01"  # Fictional amount
        },
        "applicant": {
            "type": "company",
            "externalUserId": wallet_address,
            "fullName": ""
        },
        "counterparty": {
            "paymentMethod": {
                "type": "crypto",
                "accountId": wallet_address
            }
        }
    }
    logger.info(f"Submitting address for score: {wallet_address}")
    logger.debug(f"Payload:\n{json.dumps(payload, indent=4)}")

    headers = {
        'Content-Type': 'application/json',
        'Content-Encoding': 'utf-8'
    }

    resp = sign_request(requests.Request("POST", url, data=json.dumps(payload), headers=headers))
    s = requests.Session()
    response = s.send(resp, timeout=REQUEST_TIMEOUT)

    logger.debug(f"Response Status Code: {response.status_code}")
    logger.debug(f"Response Headers: {response.headers}")
    logger.debug(f"Response Content: {response.text}")

    if response.status_code == 200:
        try:
            result = response.json()

            logger.debug(f"Full Response: {json.dumps(result, indent=4)}")  # Pretty print the full response
            logger.info("Transaction submitted successfully.")

            return external_txn_id
        except ValueError as e:
            logger.error(f"Failed to parse JSON response: {e}")
            logger.error(f"Raw Response Content: {response.text}")
            return None
    else:
        logger.error(f"Failed to submit transaction. Status: {response.status_code}, Response: {response.text}")
        return None


def get_address_score(applicant_id, wallet_address):
    external_txn_id = submit_address_request(applicant_id, wallet_address)

    if external_txn_id:
        return poll_address_score(external_txn_id)


def poll_address_score(external_txn_id, max_retries=None, delay=None):
    # Defaults are looked up at call time so that command-line overrides made in __main__ apply.
    max_retries = polling_max_retries if max_retries is None else max_retries
    delay = polling_delay if delay is None else delay
    path = f"/resources/kyt/txns/-;data.txnId={external_txn_id}/one"
    url = f"{SUMSUB_BASE_URL}{path}"

    logger.info(f"Polling transaction results for txnId: {external_txn_id}")
    logger.debug(f"URL: {url}")

    resp = sign_request(requests.Request("GET", url))
    s = requests.Session()

    for attempt in range(1, max_retries + 1):
        logger.info(f"Polling attempt {attempt}/{max_retries}...")
        response = s.send(resp, timeout=REQUEST_TIMEOUT)

        logger.debug(f"Response Status Code: {response.status_code}")
        logger.debug(f"Response Content: {response.text}")

        if response.status_code == 200:
            try:
                result = response.json()
                logger.info(f"Full Response JSON:\n{json.dumps(result, indent=4)}")

                # Check if the scoringResult is available
                score = result.get('scoringResult', {}).get('score')
                if score is not None:
                    logger.info(f"Risk Score: {score}")
                    return score

                logger.info("Results not ready yet. Retrying...")
            except ValueError as e:
                logger.error(f"Failed to parse JSON response: {e}")
        else:
            logger.error(f"Error fetching transaction results: {response.status_code}, {response.text}")

        # Wait before the next polling attempt
        time.sleep(delay)

    logger.error("Max polling attempts reached. Results not available.")
    return None


def get_applicant_data(app_id):
    """Retrieve applicant data from the external API."""
    url = SUMSUB_BASE_URL + '/resources/applicants/' + app_id + '/one'

    try:
        # Sign the request
        signed_req = sign_request(requests.Request('GET', url))

        # Send the request and handle possible network issues
        session = requests.Session()
        logger.info(f"Requesting applicant data from API for applicant {app_id}")
        response = session.send(signed_req, timeout=REQUEST_TIMEOUT)

        # Check for successful response
        response.raise_for_status()

        # Return parsed JSON if the response is valid
        return response.json()
    except requests.exceptions.Timeout:
        logger.error(f"Request timed out while retrieving data for applicant ID {app_id}")
        raise
    except requests.exceptions.RequestException as e:
        logger.error(f"Error occurred while retrieving data for applicant ID {app_id}: {e}")
        raise


def format_message(applicant_id, event_type, screening_status, wallet_address, is_valid_signature, address_score, program_participation):

    current_time = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')

    program_title = PROGRAM_PARTICIPATION_LOOKUP.get(program_participation, "Unknown Program")

    message = "### New Applicant Status\n"
    message += f"**Program:** {program_title}\n"

    message += "**Review Status:** "
    if screening_status == "GREEN":
        message += ":white_check_mark:\n"
    elif screening_status == "RED":
        message += ":x:\n"
    else:
        message += "N/A\n"

    message += "**Hash Status:**     "
    if screening_status == "GREEN":
            if is_valid_signature:
                message += "\U00002705\n"
            else:
                message += "\U0000274C\n"
    else:
        message += "N/A\n"

    message += "**Risk Score:**        "
    if screening_status == "GREEN" and address_score is not None:
        if address_score <= acceptable_risk_score:
            message += ":green_circle:\n"
        elif medium_risk_score is not None and address_score <= medium_risk_score:
            message += ":yellow_circle:\n"
        else:
            message += ":red_circle:\n"
    else:
        message += "N/A\n"

    message += "\n**Event:**\n"
    message += f"Applicant ID: {applicant_id}\n"
    message += f"Timestamp: {current_time} UTC\n"
    message += f"Event Type: {event_type}\n"

    message += "\n**Wallet:**\n"

    message += "Wallet Address: "
    if wallet_address:
        message += f"{wallet_address}\n"
    else:
        message += "N/A\n"

    message += "Risk Score: "
    if screening_status == "GREEN" and address_score is not None:
        message += f"{address_score}\n"
    else:
        message += "N/A\n"

    logging.debug(message)

    return message


def add_custom_tags(applicant_id, tags):
    url = SUMSUB_BASE_URL + '/resources/applicants/' + applicant_id + '/tags/add'

    logger.info(f"Adding tags for applicant: {applicant_id}")
    logger.debug(f"Payload:\n{json.dumps(tags, indent=4)}")

    headers = {
        'Content-Type': 'application/json',
        'Content-Encoding': 'utf-8'
    }

    resp = sign_request(requests.Request("POST", url, data=json.dumps(tags), headers=headers))

    session = requests.Session()
    response = session.send(resp, timeout=REQUEST_TIMEOUT)

    logger.debug(f"Response Status Code: {response.status_code}")
    logger.debug(f"Response Headers: {response.headers}")
    logger.debug(f"Response Content: {response.text}")

    if response.status_code == 200:
        try:
            result = response.json()
            logger.debug(f"Full Response: {json.dumps(result, indent=4)}")
            logger.info("Tags added successfully.")
            return result
        except ValueError as e:
            logger.error(f"Failed to parse JSON response: {e}")
            logger.error(f"Raw Response Content: {response.text}")
            return None
    else:
        logger.error(f"Failed to add tags. Status: {response.status_code}, Response: {response.text}")
        return None


def sign_request(request: requests.Request) -> requests.PreparedRequest:
    prep_req = request.prepare()

    now = int(time.time())
    method = request.method.upper()
    path_url = prep_req.path_url

    body = b'' if prep_req.body is None else prep_req.body
    if type(body) == str:
        body = body.encode('utf-8')

    data = str(now).encode('utf-8') + method.encode('utf-8') + path_url.encode('utf-8') + body

    signature = hmac.new(
        SUMSUB_SECRET_KEY.encode('utf-8'),
        data,
        digestmod=hashlib.sha256
    )

    prep_req.headers['X-App-Token'] = SUMSUB_APP_TOKEN
    prep_req.headers['X-App-Access-Ts'] = str(now)
    prep_req.headers['X-App-Access-Sig'] = signature.hexdigest()

    return prep_req


def verify_ethereum_signature(message, signature, expected_address):
    """True if expected_address signed message. Handles plain wallets and smart contract wallets (e.g. Safe)."""
    logger.debug(f"Verifying signature against message: -{message}-")
    logger.debug(f"Signature hash: -{signature}-")
    logger.debug(f"Expected address: -{expected_address}-")

    result = signature_verification.verify_wallet_signature(
        message, signature, expected_address, rpc_url=eth_rpc_url, policy=contract_wallet_policy
    )
    # The reason goes to the log only; the Discord message stays a plain pass/fail.
    logger.info(f"Signature check for {expected_address}: {result.status} ({result.wallet_type}: {result.detail})")
    return result.is_valid


def send_to_discord(message):
    """Send the formatted message to Discord via webhook."""
    payload = {
        'content': message
    }
    headers = {
        'Content-Type': 'application/json'
    }
    response = requests.post(DISCORD_WEBHOOK_URL, json=payload, headers=headers)
    if response.status_code != 204:
        logger.error(f'Failed to send message to Discord: {response.text}')

class DiscordataServer(BaseApplication):
    """Run the Flask app under Gunicorn, a production-grade WSGI server."""

    def __init__(self, application, options=None):
        self.options = options or {}
        self.application = application
        super().__init__()

    def load_config(self):
        for key, value in self.options.items():
            if key in self.cfg.settings and value is not None:
                self.cfg.set(key.lower(), value)

    def load(self):
        return self.application


def parse_args():
    """Parse command-line arguments, falling back to environment variables."""
    parser = argparse.ArgumentParser(description='Run the Discordata Flask application.')
    parser.add_argument('--host', type=str, default=os.environ.get('HOST', '0.0.0.0'),
                        help='The IP address to bind to (default: from HOST env var or 0.0.0.0)')
    parser.add_argument('--port', type=int, default=int(os.environ.get('PORT', 1276)),
                        help='The port number to listen on (default: from PORT env var or 1276)')
    parser.add_argument('--cert', type=str, default=os.environ.get('CERT_PATH', 'certs/cert.pem'),
                        help='Path to the SSL certificate file (default: from CERT_PATH env var)')
    parser.add_argument('--key', type=str, default=os.environ.get('KEY_PATH', 'certs/key.pem'),
                        help='Path to the SSL key file (default: from KEY_PATH env var)')
    parser.add_argument('--log-level', type=str, default=log_level,
                        choices=['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'],
                        help='Set the log level (default: from LOG_LEVEL env var or INFO)')
    parser.add_argument('--workers', type=int, default=int(os.environ.get('WORKERS', 2)),
                        help='Number of Gunicorn worker processes (default: from WORKERS env var or 2)')
    parser.add_argument('--threads', type=int, default=int(os.environ.get('THREADS', 4)),
                        help='Number of threads per worker (default: from THREADS env var or 4)')
    parser.add_argument('--signature-message', type=str, default=signature_message,
                        help='Message that must be signed by the owner address. Maybe be omitted to turn off signature checking.')
    parser.add_argument('--eth-rpc-url', type=str, default=eth_rpc_url,
                        help='Ethereum mainnet JSON-RPC URL, used to check smart contract wallet (e.g. Safe) signatures. '
                             'If omitted, only plain wallet (EOA) signatures can pass.')
    parser.add_argument('--contract-wallet-policy', type=str, default=contract_wallet_policy,
                        help='How to judge smart contract wallet signatures: '
                             f'{", ".join(signature_verification.POLICIES)} (default: from CONTRACT_WALLET_POLICY env var '
                             f'or {signature_verification.DEFAULT_POLICY}). See README.')
    parser.add_argument('--acceptable-risk-score', type=int, default=acceptable_risk_score,
                        help='Minimum address risk score required')
    parser.add_argument('--medium-risk-score', type=optional_int,
                        default='' if medium_risk_score is None else str(medium_risk_score),
                        help='Maximum address risk score shown as medium risk. Scores above the acceptable risk score, '
                             'up to and including this value, are medium. Leave blank for no medium level '
                             '(default: from MEDIUM_RISK_SCORE env var or blank)')
    parser.add_argument('--polling-max-retries', type=int, default=polling_max_retries,
                        help='Maximum number of polling requests for address score before quitting')
    parser.add_argument('--polling-delay', type=int, default=polling_delay,
                        help='Number of seconds between polling retries')
    return parser.parse_args()


def apply_args(args):
    """Apply command-line overrides to the settings read from the environment at import."""
    global log_level, LOG_LEVEL, signature_message, eth_rpc_url, contract_wallet_policy
    global acceptable_risk_score, medium_risk_score, polling_max_retries, polling_delay
    check_medium_risk_score(args.medium_risk_score, args.acceptable_risk_score)
    log_level = LOG_LEVEL = args.log_level
    signature_message = args.signature_message
    eth_rpc_url = args.eth_rpc_url
    contract_wallet_policy = signature_verification.normalise_policy(args.contract_wallet_policy)
    acceptable_risk_score = args.acceptable_risk_score
    medium_risk_score = args.medium_risk_score
    polling_max_retries = args.polling_max_retries
    polling_delay = args.polling_delay
    logging.getLogger().setLevel(log_level)
    logger.setLevel(log_level)


if __name__ == '__main__':
    args = parse_args()
    apply_args(args)

    options = {
        'bind': f'{args.host}:{args.port}',
        'certfile': args.cert,
        'keyfile': args.key,
        'workers': args.workers,
        'threads': args.threads,
        # The webhook handler calls the Sumsub API with a REQUEST_TIMEOUT-second
        # timeout, so give workers enough headroom not to be killed mid-request.
        'timeout': REQUEST_TIMEOUT * 2,
        'loglevel': args.log_level.lower(),
        # Log each request to stdout, as the Flask development server did.
        'accesslog': '-',
        'errorlog': '-',
    }
    DiscordataServer(app, options).run()
