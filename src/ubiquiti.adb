with Ada.Strings;
with Ada.Strings.Fixed;

package body Ubiquiti is

   function No_Duplicates (Addresses : Address_Vectors.Vector) return Boolean is
   begin
      for I in Addresses.First_Index .. Addresses.Last_Index loop
         for J in I + 1 .. Addresses.Last_Index loop
            if Addresses (I) = Addresses (J) then
               return False;
            end if;
         end loop;
      end loop;
      return True;
   end No_Duplicates;

   --  Big-endian 16-bit value at Data (First) and Data (First + 1).
   function Read_U16 (Data : Byte_Array; First : Natural) return U16
   is (Natural (Data (First)) * 256 + Natural (Data (First + 1)));

   function Count_Image (N : Integer) return String
   is (Ada.Strings.Fixed.Trim (N'Image, Ada.Strings.Left));

   function Parse_IP_Info (Value : Byte_Array) return IP_MAC_Address is
   begin
      if Value'Length < IPInfo_Length then
         raise Short_IP_Info with
           Count_Image (Value'Length) & " bytes, needs" & IPInfo_Length'Image;
      end if;

      return
        (MAC => MAC_Address (Value (Value'First .. Value'First + 5)),
         IP  => IP4_Address (Value (Value'First + 6 .. Value'First + 9)));
   end Parse_IP_Info;

   --  Walk the TLV fields of a v2 packet body, collecting each new IP/MAC pair.
   function Parse_V2_Fields (Fields : Byte_Array) return Address_Vectors.Vector is
      Result : Address_Vectors.Vector;
      Pos    : Natural := Fields'First; --  Start of the next field.
   begin
      while Pos <= Fields'Last loop
         declare
            Left : constant Natural := Fields'Last - Pos + 1;
         begin
            if Left < 3 then
               raise Truncated_Field_Header with Count_Image (Left) & " bytes left";
            end if;
         end;

         declare
            Kind   : constant Byte    := Fields (Pos);
            Length : constant U16     := Read_U16 (Fields, Pos + 1);
            Start  : constant Natural := Pos + 3;
            Left   : constant Natural := Fields'Last - Start + 1;
         begin
            if Length > Left then
               raise Truncated_Field with
                 "type" & Kind'Image & " needs" & Length'Image & " bytes," & Left'Image
                 & " left";
            end if;

            Pos := Start + Length;

            if Kind = IP_Info then
               declare
                  Address : constant IP_MAC_Address :=
                    Parse_IP_Info (Fields (Start .. Pos - 1));
               begin
                  if not Result.Contains (Address) then
                     Result.Append (Address);
                  end if;
               end;
            end if;
         end;
      end loop;

      return Result;
   end Parse_V2_Fields;

   function Parse (Data : Byte_Array) return Packet is
   begin
      if Data'Length < Header_Size then
         raise Too_Short with Count_Image (Data'Length) & " bytes";
      end if;

      declare
         Head      : constant Header  :=
           (Version => Data (Data'First),
            Cmd     => Data (Data'First + 1),
            Length  => Read_U16 (Data, Data'First + 2));
         Available : constant Natural := Data'Length - Header_Size;
         First     : constant Natural := Data'First + Header_Size;
      begin
         if Head.Length > Available then
            raise Length_Past_Buffer with
              "header says" & Head.Length'Image & " bytes," & Available'Image
              & " available";
         end if;

         --  Stop at the length the header gives; ignore any bytes after it.
         declare
            Fields : Byte_Array renames Data (First .. First + Head.Length - 1);
         begin
            if Head.Version = 1 and then Head.Cmd = 0 then
               if Head.Length = 0 then
                  raise Empty_V1;
               end if;
               return (Head => Head, Proto => V1, Addresses => <>);
            end if;

            if Head.Version = 2 then
               return (Head => Head, Proto => V2, Addresses => Parse_V2_Fields (Fields));
            end if;
         end;

         raise Unsupported with "version" & Head.Version'Image & " cmd" & Head.Cmd'Image;
      end;
   end Parse;

   --  Decimal digits of B, without a leading space.
   function Dec (B : Byte) return String
   is (Ada.Strings.Fixed.Trim (B'Image, Ada.Strings.Left));

   Hex_Digits : constant String := "0123456789ABCDEF";

   function Hex (B : Byte) return String
   is ([Hex_Digits (Hex_Digits'First + Natural (B / 16)),
        Hex_Digits (Hex_Digits'First + Natural (B mod 16))]);

   function Image (A : IP_MAC_Address) return String is
     (Dec (A.IP (1)) & "." & Dec (A.IP (2)) & "." & Dec (A.IP (3)) & "." & Dec (A.IP (4))
      & " -> "
      & Hex (A.MAC (1)) & ":" & Hex (A.MAC (2)) & ":" & Hex (A.MAC (3)) & ":"
      & Hex (A.MAC (4)) & ":" & Hex (A.MAC (5)) & ":" & Hex (A.MAC (6)));

end Ubiquiti;
