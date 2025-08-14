#!/usr/bin/env python3
"""
Optimized encoder script for dictionary-based binary encoding.
This script encodes a binary file using a dictionary of words,
converting each byte to a corresponding word from the dictionary.
"""

import os
import random
import argparse
from typing import List, Dict, Union, BinaryIO
import sys

# Constants
DEFAULT_OUTPUT_PATH = "/home/rsoreng/tools/mal-tools/rust-run/data/fr-payload.txt"
DEFAULT_BINARY_PATH = "/home/rsoreng/tools/mal-bin/cs/hypervisors_artic.bin"

# Embedded Spanish dictionary as array - matches es-dictionary.txt exactly
EMBEDDED_DICTIONARY = [
    "le", "la", "les", "un", "une", "des", "du", "de", "et", "ou",
    "au", "aux", "ce", "ces", "cette", "mon", "ma", "mes", "ton", "ta",
    "tes", "son", "sa", "ses", "notre", "nos", "votre", "vos", "leur", "leurs",
    "je", "tu", "il", "elle", "on", "nous", "vous", "ils", "elles", "moi",
    "toi", "lui", "eux", "qui", "que", "quoi", "dont", "quand", "comment", "pourquoi",
    "car", "mais", "donc", "pour", "par", "dans", "sur", "sous", "avec", "sans",
    "en", "vers", "avant", "apres", "pendant", "depuis", "jusque", "entre", "parmi", "selon",
    "malgre", "sauf", "hormis", "etre", "avoir", "faire", "dire", "aller", "venir", "voir",
    "savoir", "pouvoir", "vouloir", "falloir", "devoir", "prendre", "mettre", "passer", "donner", "trouver",
    "rendre", "parler", "aimer", "croire", "demander", "jouer", "suivre", "attendre", "entendre", "montrer",
    "servir", "partir", "sortir", "vivre", "mourir", "ouvrir", "perdre", "penser", "sentir", "sembler",
    "tenir", "comprendre", "connaitre", "ecrire", "conduire", "courir", "dormir", "lire", "manger", "boire",
    "homme", "femme", "enfant", "garcon", "fille", "ami", "famille", "pere", "mere", "frere",
    "soeur", "mari", "monde", "pays", "ville", "maison", "rue", "eau", "feu", "terre",
    "mer", "ciel", "soleil", "lune", "vent", "pluie", "neige", "arbre", "fleur", "animal",
    "chien", "chat", "oiseau", "poisson", "corps", "tete", "main", "pied", "bras", "jambe",
    "coeur", "temps", "jour", "nuit", "matin", "soir", "annee", "mois", "semaine", "heure",
    "minute", "vie", "mort", "travail", "argent", "chose", "fois", "cote", "place", "cas",
    "point", "exemple", "partie", "question", "raison", "air", "bout", "debut", "fin", "cours",
    "moment", "effet", "suite", "ordre", "genre", "sorte", "espece", "forme", "groupe", "ligne",
    "mesure", "moyen", "nombre", "part", "personne", "sens", "projet", "type", "voix", "affaire",
    "besoin", "compte", "coup", "endroit", "etat", "face", "force", "idee", "image", "jeu",
    "long", "mot", "nom", "prix", "sujet", "vue", "grand", "petit", "bon", "bien",
    "beau", "nouveau", "jeune", "vieux", "mauvais", "haut", "bas", "premier", "dernier", "autre",
    "meme", "tout", "rien", "peu", "beaucoup", "trop", "plus", "moins", "aussi", "jamais",
    "toujours", "souvent", "oui", "non", "ici", "cela", "puis", "comme", "alors", "bureau"
]

def load_dictionary() -> List[str]:
    """Load dictionary words from embedded array."""
    print(f"Loading embedded dictionary with {len(EMBEDDED_DICTIONARY)} words...")
    if len(EMBEDDED_DICTIONARY) < 256:
        print(f"Warning: Dictionary has only {len(EMBEDDED_DICTIONARY)} words, which is less than 256 required for unique mapping.")
        print("Some byte values will share the same word encoding.")
    
    return EMBEDDED_DICTIONARY

def read_binary_file(binary_path: str) -> bytes:
    """Read binary data from a file."""
    print(f"Reading binary file: {binary_path}")
    
    try:
        # Check if file exists first
        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"Binary file {binary_path} not found.")
        
        # Get file size
        file_size = os.path.getsize(binary_path)
        print(f"File size: {file_size} bytes")
        
        # Read the binary data
        with open(binary_path, 'rb') as binary_file:
            data = binary_file.read()
            print(f"Successfully read {len(data)} bytes from {binary_path}")
            return data
            
    except FileNotFoundError as e:
        print(f"Error: {e}")
        print("Creating a mock binary file for testing...")
        return create_mock_binary_file(binary_path)
    except Exception as e:
        print(f"Error reading binary file: {e}")
        sys.exit(1)

def create_mock_binary_file(binary_path: str) -> bytes:
    """Create a mock binary file for testing and return its contents."""
    print(f"Creating mock binary file at {binary_path} for testing...")
    
    # Create directory if it doesn't exist
    os.makedirs(os.path.dirname(binary_path), exist_ok=True)
    
    # Generate some test binary data (simulating a shellcode)
    # This is just for testing - in a real scenario you would use actual shellcode
    mock_data = bytes([random.randint(0, 255) for _ in range(256)])
    
    try:
        with open(binary_path, 'wb') as binary_file:
            binary_file.write(mock_data)
        print(f"Mock binary file created successfully at {binary_path}")
        return mock_data
    except Exception as e:
        print(f"Error creating mock binary file: {e}")
        sys.exit(1)

def process_single_byte(byte: int, words: List[str]) -> str:
    """Process a single byte and return the corresponding word."""
    # Use modulo to handle dictionaries with fewer than 256 words
    word_index = byte % len(words)
    return words[word_index]

def calculate_progress_interval(total_bytes: int) -> int:
    """Calculate appropriate progress reporting interval based on file size."""
    if total_bytes <= 100:
        return 10  # Every 10 bytes for small files
    elif total_bytes <= 10000:
        return 100  # Every 100 bytes for medium files
    else:
        return 1000  # Every 1000 bytes for large files

def encode_binary_streaming_per_byte(
    words: List[str], 
    binary_data: bytes, 
    output_path: str
) -> None:
    """Encode binary data using streaming byte-by-byte processing with pipe-delimited output."""
    print(f"Starting streaming byte-by-byte encoding process...")
    print(f"Encoding {len(binary_data)} bytes of binary data...")
    print(f"Output format: Pipe-delimited words for include_str! embedding")
    
    # Ensure we have enough words (at least 256 for all possible byte values)
    if len(words) < 256:
        print(f"Warning: Dictionary has only {len(words)} words, which is less than 256 required for unique mapping.")
        print("Some byte values will share the same word encoding.")
    
    # Calculate progress reporting interval
    progress_interval = calculate_progress_interval(len(binary_data))
    print(f"Progress will be reported every {progress_interval} bytes")
    
    print(f"Writing to output file: {output_path}")
    
    try:
        # Ensure output directory exists
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        with open(output_path, 'w', encoding='utf-8') as output_file:
            # Write header comments for debugging
            output_file.write(f"// Encoded payload for include_str! embedding\n")
            output_file.write(f"// Generated by encoder.py - Streaming byte-by-byte processing\n")
            output_file.write(f"// Format: Pipe-delimited words\n")
            output_file.write(f"// Total encoded words: {len(binary_data)}\n")
            output_file.write(f"// Original binary size: {len(binary_data)} bytes\n")
            output_file.write(f"// Processing method: Streaming byte-by-byte\n")
            output_file.write(f"// Usage: const ENCODED_PAYLOAD: &str = include_str!(\"../data/fr-payload.txt\");\n")
            output_file.write(f"//\n")
            
            # Process each byte and build pipe-delimited string
            encoded_words = []
            for i, byte in enumerate(binary_data):
                # Process single byte to get corresponding word
                word = process_single_byte(byte, words)
                encoded_words.append(word)
                
                # Progress reporting
                if (i + 1) % progress_interval == 0 or i == len(binary_data) - 1:
                    percentage = ((i + 1) / len(binary_data)) * 100
                    print(f"Processed {i + 1}/{len(binary_data)} bytes ({percentage:.1f}%)")
            
            # Write the pipe-delimited payload
            payload_string = "|".join(encoded_words)
            output_file.write(payload_string)
            
        print(f"Streaming encoding completed successfully!")
        print(f"Binary data encoded and saved to {output_path}")
        print(f"Encoded {len(binary_data)} bytes into {len(binary_data)} words")
        print(f"Output format: Pipe-delimited string for include_str! embedding")
        print(f"File size: {len(payload_string)} characters")
        
    except Exception as e:
        print(f"Error during streaming encoding: {e}")
        sys.exit(1)

def encode_binary_with_dictionary_legacy(
    words: List[str], 
    binary_data: bytes, 
    output_path: str
) -> None:
    """Legacy batch encoding method - kept for compatibility."""
    print(f"Starting legacy batch encoding process...")
    print(f"Encoding {len(binary_data)} bytes of binary data...")
    
    # Ensure we have enough words (at least 256 for all possible byte values)
    if len(words) < 256:
        print(f"Warning: Dictionary has only {len(words)} words, which is less than 256 required for unique mapping.")
        print("Some byte values will share the same word encoding.")
    
    # Create a mapping from byte values to words - each byte maps to word at that index
    # This matches exactly how the Rust decoder works: word index = byte value
    encoded_words = []
    
    print("Processing bytes...")
    for i, byte in enumerate(binary_data):
        # Use modulo to handle dictionaries with fewer than 256 words
        word_index = byte % len(words)
        word = words[word_index]
        encoded_words.append(word)
        
        # Progress indicator for large files
        if i % 50 == 0 or i == len(binary_data) - 1:
            print(f"Processed {i + 1}/{len(binary_data)} bytes...")
    
    print(f"Encoding complete. Writing to output file: {output_path}")
    
    # Write the encoded result as Rust building variable
    try:
        # Ensure output directory exists
        output_dir = os.path.dirname(output_path)
        if output_dir:  # Only create directory if there is a directory component
            os.makedirs(output_dir, exist_ok=True)
        
        with open(output_path, 'w', encoding='utf-8') as output_file:
            output_file.write("// Encoded payload as building variable\n")
            output_file.write("// Generated by encoder.py - Legacy batch processing\n")
            output_file.write("const ENCODED_PAYLOAD_PARTS: &[&str] = &[\n")
            
            # Group words in chunks of 8 for better readability
            chunk_size = 8
            total_chunks = (len(encoded_words) + chunk_size - 1) // chunk_size
            
            for i in range(0, len(encoded_words), chunk_size):
                chunk = encoded_words[i:i + chunk_size]
                # Format each word with quotes and escape any quotes in the words
                formatted_words = []
                for word in chunk:
                    # Escape any quotes in the word
                    escaped_word = word.replace('"', '\\"')
                    formatted_words.append(f'"{escaped_word}"')
                
                line = "    " + ", ".join(formatted_words)
                
                # Add comma if not the last chunk
                if i + chunk_size < len(encoded_words):
                    line += ","
                
                output_file.write(line + "\n")
                
                # Progress indicator
                chunk_num = (i // chunk_size) + 1
                if chunk_num % 10 == 0 or chunk_num == total_chunks:
                    print(f"Written {chunk_num}/{total_chunks} chunks...")
            
            output_file.write("];\n")
            
            # Also write the total count for verification
            output_file.write(f"\n// Total encoded words: {len(encoded_words)}\n")
            output_file.write(f"// Original binary size: {len(binary_data)} bytes\n")
            
        print(f"Binary data encoded successfully and saved to {output_path}")
        print(f"Encoded {len(binary_data)} bytes into {len(encoded_words)} words")
        print(f"Output formatted as Rust building variable with {total_chunks} lines")
        
    except Exception as e:
        print(f"Error writing to output file: {e}")
        sys.exit(1)

# Main encoding function - now uses streaming by default
def encode_binary_with_dictionary(
    words: List[str], 
    binary_data: bytes, 
    output_path: str,
    use_streaming: bool = True
) -> None:
    """Encode binary data using dictionary words and save to output file as Rust building variable.
    
    Args:
        words: Dictionary words for encoding
        binary_data: Binary data to encode
        output_path: Output file path
        use_streaming: If True, use streaming byte-by-byte processing (default)
                      If False, use legacy batch processing
    """
    if use_streaming:
        encode_binary_streaming_per_byte(words, binary_data, output_path)
    else:
        encode_binary_with_dictionary_legacy(words, binary_data, output_path)

def main():
    """Main function to parse arguments and run the encoder."""
    parser = argparse.ArgumentParser(description='Dictionary-based binary encoder using embedded Spanish dictionary.')
    parser.add_argument('--binary', '-b', default=DEFAULT_BINARY_PATH,
                        help=f'Path to the binary file to encode (default: {DEFAULT_BINARY_PATH})')
    parser.add_argument('--output', '-o', default=DEFAULT_OUTPUT_PATH,
                        help=f'Path to the output file (default: {DEFAULT_OUTPUT_PATH})')
    parser.add_argument('--create-mock', '-m', action='store_true',
                        help='Create a mock binary file even if the binary file exists')
    parser.add_argument('--verbose', '-v', action='store_true',
                        help='Enable verbose output')
    parser.add_argument('--legacy', '-l', action='store_true',
                        help='Use legacy batch processing instead of streaming byte-by-byte processing')
    parser.add_argument('--streaming', '-s', action='store_true',
                        help='Force streaming byte-by-byte processing (default behavior)')
    
    args = parser.parse_args()
    
    # Determine processing method
    if args.legacy and args.streaming:
        print("Error: Cannot specify both --legacy and --streaming options")
        sys.exit(1)
    
    use_streaming = not args.legacy  # Default to streaming unless legacy is specified
    processing_method = "Streaming byte-by-byte" if use_streaming else "Legacy batch"
    
    # Display program information
    print(f"Dictionary-based Binary Encoder")
    print(f"================================")
    print(f"Using embedded Spanish dictionary with {len(EMBEDDED_DICTIONARY)} words")
    print(f"Processing method: {processing_method}")
    print(f"Binary file: {args.binary}")
    print(f"Output file: {args.output}")
    print(f"Verbose mode: {args.verbose}")
    print()
    
    # Load the embedded dictionary
    words = load_dictionary()
    print(f"Loaded {len(words)} words from embedded dictionary")
    print()
    
    # Read the binary data or create mock data
    if args.create_mock:
        print("Creating mock binary file as requested...")
        binary_data = create_mock_binary_file(args.binary)
    else:
        binary_data = read_binary_file(args.binary)
    
    print()
    
    # Encode the binary data and save to output
    encode_binary_with_dictionary(words, binary_data, args.output, use_streaming=use_streaming)
    
    print()
    print("Encoding completed successfully!")
    print(f"Processing method used: {processing_method}")
    print(f"The encoded file can now be used with the Rust decoder in src/main.rs")
    
    # Show first few encoded words if verbose
    if args.verbose and len(binary_data) > 0:
        print("\nFirst 10 bytes and their encoded words:")
        words_to_show = min(10, len(binary_data))
        for i in range(words_to_show):
            byte_val = binary_data[i]
            word_index = byte_val % len(words)
            word = words[word_index]
            print(f"  Byte {i:3d}: 0x{byte_val:02X} ({byte_val:3d}) -> '{word}'")

if __name__ == "__main__":
    main()
