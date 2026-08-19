import os
import hashlib
import shutil
import tempfile
from datetime import datetime
from PIL import Image
from PIL.ExifTags import TAGS


EDITING_SOFTWARE = [
    "photoshop",
    "gimp",
    "lightroom",
    "canva",
    "paint",
    "snapseed",
    "picsart",
    "illustrator"
]



def calculate_hash(file_path, algorithm):
    hash_object = hashlib.new(algorithm)

    with open(file_path, "rb") as file:
        while True:
            data = file.read(8192)

            if not data:
                break

            hash_object.update(data)

    return hash_object.hexdigest()



def extract_exif(image):

    exif_data = {}

    try:
        exif = image.getexif()

        if not exif:
            return exif_data

        for tag_id, value in exif.items():

            tag_name = TAGS.get(tag_id, str(tag_id))

            if isinstance(value, bytes):
                try:
                    value = value.decode(errors="ignore")
                except:
                    value = str(value)

            exif_data[tag_name] = value

    except Exception as error:
        print("EXIF extraction error:", error)

    return exif_data


def detect_suspicious_indicators(
        image_path,
        image_format,
        exif_data):

    indicators = []

    # Check missing EXIF
    if not exif_data:
        indicators.append(
            "No EXIF metadata found"
        )

    # Check editing software
    software = str(
        exif_data.get("Software", "")
    ).lower()

    for editor in EDITING_SOFTWARE:

        if editor in software:

            indicators.append(
                f"Image-processing software detected: {software}"
            )

            break

    # Check extension mismatch
    extension = os.path.splitext(
        image_path
    )[1].lower().replace(".", "")

    format_mapping = {
        "JPEG": "jpg",
        "PNG": "png",
        "GIF": "gif",
        "BMP": "bmp",
        "WEBP": "webp"
    }

    expected_extension = format_mapping.get(
        image_format
    )

    if expected_extension and extension != expected_extension:

        indicators.append(
            f"File extension mismatch: "
            f".{extension} vs actual format {image_format}"
        )

    return indicators


def analyze_image(image_path):

    print("\nStarting Digital Image Forensic Analysis...")


    temp_directory = tempfile.mkdtemp(
        prefix="image_forensic_"
    )

    copied_image = os.path.join(
        temp_directory,
        os.path.basename(image_path)
    )

    shutil.copy2(
        image_path,
        copied_image
    )

    print("STEP 1: Creating forensic copy")
    print("Copy:", copied_image)


    print("STEP 2: Calculating cryptographic hashes")

    md5_hash = calculate_hash(
        copied_image,
        "md5"
    )

    sha256_hash = calculate_hash(
        copied_image,
        "sha256"
    )


    print("STEP 3: Reading image properties")

    image = Image.open(copied_image)

    image_format = image.format
    width, height = image.size
    color_mode = image.mode

    file_size = os.path.getsize(
        copied_image
    )


    print("STEP 4: Extracting EXIF metadata")

    exif_data = extract_exif(image)


    modification_time = datetime.fromtimestamp(
        os.path.getmtime(copied_image)
    )



    print("STEP 5: Checking forensic indicators")

    indicators = detect_suspicious_indicators(
        copied_image,
        image_format,
        exif_data
    )

    

    print("STEP 6: Generating forensic report")

    os.makedirs("reports", exist_ok=True)

    report_file = os.path.join(
        "reports",
        "digital_image_forensic_report.txt"
    )

    with open(
        report_file,
        "w",
        encoding="utf-8"
    ) as report:

        report.write(
            "========================================\n"
        )

        report.write(
            " DIGITAL IMAGE FORENSIC REPORT\n"
        )

        report.write(
            "========================================\n\n"
        )

        report.write(
            f"Image File      : {os.path.basename(image_path)}\n"
        )

        report.write(
            f"File Size       : {file_size} bytes\n"
        )

        report.write(
            f"Image Format    : {image_format}\n"
        )

        report.write(
            f"Dimensions      : {width} x {height}\n"
        )

        report.write(
            f"Color Mode      : {color_mode}\n"
        )

        report.write(
            f"Modified Time   : {modification_time}\n\n"
        )

        report.write(
            "----------------------------------------\n"
        )

        report.write(
            "CRYPTOGRAPHIC HASHES\n"
        )

        report.write(
            "----------------------------------------\n"
        )

        report.write(
            f"MD5             : {md5_hash}\n"
        )

        report.write(
            f"SHA-256         : {sha256_hash}\n\n"
        )

        report.write(
            "----------------------------------------\n"
        )

        report.write(
            "EXIF METADATA\n"
        )

        report.write(
            "----------------------------------------\n"
        )

        if exif_data:

            for key, value in exif_data.items():

                report.write(
                    f"{key}: {value}\n"
                )

        else:

            report.write(
                "No EXIF metadata found.\n"
            )

        report.write("\n")

        report.write(
            "----------------------------------------\n"
        )

        report.write(
            "FORENSIC INDICATORS\n"
        )

        report.write(
            "----------------------------------------\n"
        )

        if indicators:

            for indicator in indicators:

                report.write(
                    f"[WARNING] {indicator}\n"
                )

        else:

            report.write(
                "[OK] No basic suspicious indicators detected.\n"
            )

        report.write("\n")

        report.write(
            "Note: Indicators are not proof of image "
            "manipulation and require further investigation.\n"
        )

        report.write(
            "\n========================================\n"
        )


    print("\n========================================")
    print(" DIGITAL IMAGE FORENSIC REPORT")
    print("========================================")

    print("File:", os.path.basename(image_path))
    print("Format:", image_format)
    print("Dimensions:", width, "x", height)
    print("Size:", file_size, "bytes")

    print("\nMD5:")
    print(md5_hash)

    print("\nSHA-256:")
    print(sha256_hash)

    print("\nEXIF Metadata:")

    if exif_data:

        for key, value in exif_data.items():

            print(
                f" - {key}: {value}"
            )

    else:

        print(" - No EXIF metadata found.")

    print("\nForensic Indicators:")

    if indicators:

        for indicator in indicators:

            print(
                " - WARNING:",
                indicator
            )

    else:

        print(
            " - No basic suspicious indicators detected."
        )

    print(
        "\nReport generated:",
        report_file
    )

    print("========================================")




def main():

    print("========================================")
    print(" DIGITAL IMAGE FORENSIC ANALYZER")
    print("========================================")

    image_path = input(
        "Enter image path: "
    ).strip()

    if not os.path.exists(image_path):

        print(
            "ERROR: Image file not found."
        )

        return

    try:

        analyze_image(image_path)

    except Exception as error:

        print(
            "\nAnalysis failed:",
            error
        )


if __name__ == "__main__":
    main()