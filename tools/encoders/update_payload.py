#!/usr/bin/env python3
"""
Simplified payload updater for the new pipe-delimited format.
This script runs the encoder to generate payload.txt which is then
embedded into the Rust binary at compile time using include_str!.
"""

import subprocess
import sys
import os

def run_encoder():
    """Run the encoder to generate payload.txt"""
    print("=== PAYLOAD UPDATE PROCESS ===")
    print("Running encoder to generate payload.txt...")
    
    try:
        # Run the encoder with default settings
        result = subprocess.run([
            'python3', 'encoder.py'
        ], capture_output=True, text=True, cwd='/home/rsoreng/tools/mal-tools/rust-run')
        
        if result.returncode == 0:
            print("✓ Encoder completed successfully")
            print("✓ payload.txt has been generated/updated")
            print("\nEncoder output:")
            print(result.stdout)
            
            # Check if payload.txt exists and show its size
            payload_path = '/home/rsoreng/tools/mal-tools/rust-run/payload.txt'
            if os.path.exists(payload_path):
                size = os.path.getsize(payload_path)
                print(f"✓ payload.txt size: {size} bytes")
                
                # Show first few lines for verification
                with open(payload_path, 'r') as f:
                    lines = f.readlines()
                    print(f"✓ payload.txt contains {len(lines)} lines")
                    print("✓ First few lines:")
                    for i, line in enumerate(lines[:5]):
                        print(f"  {i+1}: {line.strip()}")
                    
                    # Find the actual payload line (non-comment)
                    payload_line = None
                    for line in lines:
                        if not line.strip().startswith('//') and line.strip():
                            payload_line = line.strip()
                            break
                    
                    if payload_line:
                        word_count = len(payload_line.split('|'))
                        print(f"✓ Encoded words in payload: {word_count}")
            
            return True
        else:
            print("✗ Encoder failed")
            print("Error output:")
            print(result.stderr)
            return False
            
    except Exception as e:
        print(f"✗ Error running encoder: {e}")
        return False

def verify_compilation():
    """Verify that the Rust code compiles with the new payload"""
    print("\n=== COMPILATION VERIFICATION ===")
    print("Checking Rust compilation...")
    
    try:
        result = subprocess.run([
            'cargo', 'check'
        ], capture_output=True, text=True, cwd='/home/rsoreng/tools/mal-tools/rust-run')
        
        if result.returncode == 0:
            print("✓ Rust compilation check passed")
            if result.stderr:
                print("Warnings:")
                print(result.stderr)
            return True
        else:
            print("✗ Rust compilation check failed")
            print("Error output:")
            print(result.stderr)
            return False
            
    except Exception as e:
        print(f"✗ Error checking compilation: {e}")
        return False

def main():
    """Main function to update payload and verify compilation"""
    print("Simplified Payload Updater")
    print("==========================")
    print("This script generates payload.txt which is embedded at compile time.")
    print()
    
    # Step 1: Run encoder to generate payload.txt
    if not run_encoder():
        print("\n✗ Payload update failed!")
        sys.exit(1)
    
    # Step 2: Verify compilation works
    if not verify_compilation():
        print("\n✗ Compilation verification failed!")
        sys.exit(1)
    
    print("\n=== UPDATE COMPLETE ===")
    print("✓ payload.txt has been generated")
    print("✓ Rust compilation verified")
    print("✓ The payload is now embedded in the binary at compile time")
    print()
    print("Next steps:")
    print("1. Run 'cargo build --release' to compile the final executable")
    print("2. The resulting binary will be completely self-contained")
    print("3. No external files needed for execution")
    print()
    print("File structure:")
    print("- payload.txt: Generated payload (needed only for compilation)")
    print("- src/main.rs: Uses include_str!(\"../payload.txt\") to embed payload")
    print("- Final executable: Contains embedded payload, no external dependencies")

if __name__ == "__main__":
    main()
